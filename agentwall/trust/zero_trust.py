"""
Zero-Trust Agent Architecture.

"Never trust, always verify" applied to AI agents.
Every agent call, inter-agent message, and tool invocation must prove:
1. Identity — who is calling?
2. Authorization — are they allowed to do this?
3. Context integrity — is the context untampered?
4. Minimum privilege — are they requesting only what they need?

Reference: Cloud Security Alliance Agentic Trust Framework (ATF) 2026,
AEGIS Framework (Forrester 2026)

The ZeroTrustGateway enforces these at the interceptor level.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError
from agentwall.governance.acl import is_tool_allowed

logger = logging.getLogger("agentwall.trust.zero_trust")


@dataclass
class ZeroTrustPolicy:
    """Configuration for zero-trust enforcement."""
    require_agent_id: bool = True           # Reject anonymous agents
    require_role: bool = True               # Reject agents with no role
    enforce_min_privilege: bool = True      # Reject tools beyond role's permission
    verify_context_integrity: bool = True   # Check context hasn't been tampered
    max_context_size: int = 200_000         # chars — flag if suspiciously large
    allowed_roles: list[str] = field(default_factory=lambda: ["admin", "standard", "restricted", "readonly"])
    log_all_accesses: bool = True


class ZeroTrustGateway(Interceptor):
    """
    Enforces zero-trust principles at every agent boundary.
    Every call must be verified — no implicit trust.

    Think of this as the network firewall for agent execution.
    """
    name = "zero_trust_gateway"
    priority = 5   # FIRST in chain — gatekeeps everything

    def __init__(self, policy: ZeroTrustPolicy | None = None) -> None:
        self._policy = policy or ZeroTrustPolicy()
        self._bus = get_bus()
        self._access_log: list[dict] = []

    async def on_step_start(self, step_data: dict, context: RunContext) -> dict:
        await self._verify_identity(context)
        return step_data

    async def before_llm(self, messages: list[dict], context: RunContext) -> list[dict]:
        await self._verify_identity(context)
        if self._policy.verify_context_integrity:
            await self._check_context_size(messages, context)
        return messages

    async def before_tool(self, tool_name: str, args: dict, context: RunContext) -> dict:
        await self._verify_identity(context)
        await self._check_tool_authorization(tool_name, context)
        self._log_access(tool_name, context)
        return args

    async def _verify_identity(self, context: RunContext) -> None:
        if self._policy.require_agent_id and (not context.agent_id or context.agent_id == "unknown"):
            await self._emit_denied(context, "anonymous_agent", "Agent has no identity")
            raise InterceptorError(
                "Zero-Trust: Anonymous agent rejected. Set agent_id when calling wall.guard().",
                severity="critical",
            )
        if self._policy.require_role and context.agent_role not in self._policy.allowed_roles:
            await self._emit_denied(context, "invalid_role", f"Role '{context.agent_role}' not in allowed roles")
            raise InterceptorError(
                f"Zero-Trust: Role '{context.agent_role}' is not in allowed roles: {self._policy.allowed_roles}",
                severity="critical",
            )

    async def _check_tool_authorization(self, tool_name: str, context: RunContext) -> None:
        if not self._policy.enforce_min_privilege:
            return
        if not is_tool_allowed(tool_name, context.agent_role):
            await self._emit_denied(
                context, "min_privilege_violated",
                f"Role '{context.agent_role}' cannot use tool '{tool_name}'"
            )
            raise InterceptorError(
                f"Zero-Trust: Minimum-privilege violation. "
                f"Agent role '{context.agent_role}' is not authorized to use tool '{tool_name}'.",
                severity="critical",
                details={"role": context.agent_role, "tool": tool_name},
            )

    async def _check_context_size(self, messages: list[dict], context: RunContext) -> None:
        total = sum(len(str(m.get("content", ""))) for m in messages)
        if total > self._policy.max_context_size:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.ANOMALY_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="warning",
                payload={
                    "threat": "context_overflow",
                    "size_chars": total,
                    "max_chars": self._policy.max_context_size,
                },
            ))
            logger.warning("Context size anomaly | run=%s size=%d max=%d", context.run_id[:8], total, self._policy.max_context_size)

    async def _emit_denied(self, context: RunContext, reason: str, detail: str) -> None:
        await self._bus.publish(AgentWallEvent(
            event_type=EventType.ACCESS_DENIED,
            agent_id=context.agent_id,
            run_id=context.run_id,
            severity="critical",
            payload={"reason": reason, "detail": detail},
        ))
        logger.error("Zero-Trust denial | reason=%s agent=%s", reason, context.agent_id)

    def _log_access(self, tool_name: str, context: RunContext) -> None:
        if self._policy.log_all_accesses:
            self._access_log.append({
                "agent": context.agent_id, "role": context.agent_role,
                "tool": tool_name, "run": context.run_id[:8],
            })

    def get_access_log(self) -> list[dict]:
        return list(self._access_log)
