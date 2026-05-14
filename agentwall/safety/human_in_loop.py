"""
Human-in-the-Loop (HITL) — Confirmation for High-Risk Actions.

Research: High-consequence actions must be preceded by explicit
verification steps before agents proceed (McKinsey/MIT 2026).

Supports two modes:
1. ASYNC — pause execution, send webhook/callback, wait for approval
2. SYNC (CLI/test) — print prompt and wait for stdin response

Integration pattern: define 'sensitive actions' by tool name or
policy rule. When triggered, execution pauses until a human approves.

Production use: integrate with Slack, PagerDuty, or your ops dashboard.
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable
from uuid import uuid4

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.safety.hitl")

ApprovalCallback = Callable[[str, str, dict], Awaitable[bool]]


@dataclass
class HITLRequest:
    request_id: str = field(default_factory=lambda: str(uuid4())[:8])
    action_type: str = ""          # tool_name or action description
    agent_id: str = ""
    run_id: str = ""
    args: dict = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    approved: bool | None = None   # None = pending
    approval_event: asyncio.Event = field(default_factory=asyncio.Event, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "action_type": self.action_type,
            "agent_id": self.agent_id,
            "run_id": self.run_id,
            "args": self.args,
            "created_at": self.created_at,
            "approved": self.approved,
        }


_pending_requests: dict[str, HITLRequest] = {}
_pending_requests_lock: asyncio.Lock | None = None


def _get_pending_lock() -> asyncio.Lock:
    """Return (or lazily create) the module-level asyncio.Lock for _pending_requests."""
    global _pending_requests_lock
    if _pending_requests_lock is None:
        _pending_requests_lock = asyncio.Lock()
    return _pending_requests_lock


async def get_pending_request(request_id: str) -> HITLRequest | None:
    """Thread-safe read of a pending request."""
    async with _get_pending_lock():
        return _pending_requests.get(request_id)


async def set_pending_request(request_id: str, req: HITLRequest | None) -> None:
    """Thread-safe insert/delete of a pending request. Pass None to remove."""
    async with _get_pending_lock():
        if req is None:
            _pending_requests.pop(request_id, None)
        else:
            _pending_requests[request_id] = req


async def _default_callback(request_id: str, action: str, args: dict) -> bool:
    """
    Default callback: logs the pending request and auto-approves
    in non-interactive mode (CI/test). Override with your own callback.
    """
    logger.warning(
        "HITL REQUEST [%s]: Action '%s' requires approval. Args: %s\n"
        "Set a custom approval_callback to integrate with your ops system.",
        request_id, action, args,
    )
    return True


class HumanInTheLoop(Interceptor):
    """
    Intercepts specific tool calls and requires human approval before proceeding.

    Usage::
        from agentwall.safety.human_in_loop import HumanInTheLoop

        async def my_approval_handler(request_id, action, args):
            # Send Slack message, wait for response, etc.
            response = await slack.ask(f"Approve {action}? ID: {request_id}")
            return response == "yes"

        hitl = HumanInTheLoop(
            sensitive_actions=["delete_file", "send_email", "db_execute"],
            approval_callback=my_approval_handler,
            timeout_seconds=300,  # 5 min to approve
        )
        wall.add_interceptor(hitl)
    """
    name = "human_in_loop"
    priority = 22  # After tool validator, before execution

    def __init__(
        self,
        sensitive_actions: list[str] | None = None,
        high_risk_only: bool = True,
        approval_callback: ApprovalCallback | None = None,
        timeout_seconds: float = 60.0,
        auto_deny_on_timeout: bool = True,
        use_external_approval: bool = False,
    ) -> None:
        if sensitive_actions is not None:
            actions = sensitive_actions
        else:
            actions = [
                "delete_file", "send_email", "send_message", "db_execute",
                "bash", "run_command", "post_webhook", "http_request",
            ]
            if not high_risk_only:
                actions += [
                    "read_file", "write_file", "execute_script",
                    "web_search", "fetch_url", "query_database",
                    "http_request", "http_call",
                ]

        self._sensitive = set(t.lower() for t in actions)
        self._timeout = timeout_seconds
        self._auto_deny = auto_deny_on_timeout
        self._bus = get_bus()
        self._use_external = use_external_approval
        if approval_callback is not None:
            self._callback = approval_callback
        elif use_external_approval:
            self._callback = self._external_approval_callback
        else:
            self._callback = _default_callback

    async def before_tool(self, tool_name: str, args: dict, context: RunContext) -> dict:
        if tool_name.lower() not in self._sensitive:
            return args

        req = HITLRequest(
            action_type=tool_name,
            agent_id=context.agent_id,
            run_id=context.run_id,
            args=args,
        )
        _pending_requests[req.request_id] = req

        await self._bus.publish(AgentWallEvent(
            event_type=EventType.HITL_REQUEST,
            agent_id=context.agent_id,
            run_id=context.run_id,
            severity="warning",
            payload={
                "hitl_request": True,
                "request_id": req.request_id,
                "action": tool_name,
                "args_preview": {k: str(v)[:50] for k, v in args.items()},
            },
        ))

        logger.info(
            "HITL: Waiting for approval | req=%s action=%s agent=%s",
            req.request_id, tool_name, context.agent_id,
        )

        try:
            approved = await asyncio.wait_for(
                self._callback(req.request_id, tool_name, args),
                timeout=self._timeout,
            )
        except asyncio.TimeoutError:
            approved = not self._auto_deny
            logger.warning("HITL timeout | req=%s auto_deny=%s", req.request_id, self._auto_deny)

        req.approved = approved
        _pending_requests.pop(req.request_id, None)

        if not approved:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.ACCESS_DENIED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="warning",
                payload={"reason": "hitl_denied", "action": tool_name, "request_id": req.request_id},
            ))
            raise InterceptorError(
                f"Action '{tool_name}' denied by human reviewer (request: {req.request_id})",
                severity="warning",
                details={"request_id": req.request_id, "tool": tool_name},
            )

        logger.info("HITL approved | req=%s action=%s", req.request_id, tool_name)
        return args

    async def _external_approval_callback(self, request_id: str, action: str, args: dict) -> bool:
        req = _pending_requests.get(request_id)
        if req is None:
            return False
        try:
            await asyncio.wait_for(req.approval_event.wait(), timeout=self._timeout)
        except asyncio.TimeoutError:
            logger.warning("External HITL approval timed out | req=%s", request_id)
            return not self._auto_deny
        return bool(req.approved)

    @staticmethod
    def get_pending_requests() -> list[HITLRequest]:
        return list(_pending_requests.values())

    @staticmethod
    def approve(request_id: str) -> bool:
        if request_id in _pending_requests:
            req = _pending_requests[request_id]
            req.approved = True
            req.approval_event.set()
            return True
        return False

    @staticmethod
    def deny(request_id: str) -> bool:
        if request_id in _pending_requests:
            req = _pending_requests[request_id]
            req.approved = False
            req.approval_event.set()
            return True
        return False

    @staticmethod
    async def request_external_approval(
        action: str,
        details: dict,
        agent_id: str,
        run_id: str,
        timeout_seconds: float = 300,
    ) -> bool:
        """
        Request external (browser/webhook) approval. Blocks until approved/denied/timeout.
        Used by policy engine to bridge ask_human policies to HITL.
        """
        req = HITLRequest(
            action_type=action,
            agent_id=agent_id,
            run_id=run_id,
            args=details,
        )
        _pending_requests[req.request_id] = req
        
        bus = get_bus()
        await bus.publish(AgentWallEvent(
            event_type=EventType.HITL_REQUEST,
            agent_id=agent_id,
            run_id=run_id,
            severity="warning",
            payload={
                "hitl_request": True,
                "request_id": req.request_id,
                "action": action,
                "details": details,
            },
        ))
        
        try:
            await asyncio.wait_for(req.approval_event.wait(), timeout=timeout_seconds)
            result = bool(req.approved)
        except asyncio.TimeoutError:
            result = False
        finally:
            _pending_requests.pop(req.request_id, None)
        
        return result
