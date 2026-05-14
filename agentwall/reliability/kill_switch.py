"""
Kill switch interceptor.

Allows AgentWall to terminate an active run when requested from the UI or API.
"""
from __future__ import annotations

import logging
from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.reliability.kill_switch")


class KillSwitchInterceptor(Interceptor):
    name = "kill_switch"
    priority = 6

    def __init__(self) -> None:
        self._bus = get_bus()

    async def before_llm(self, messages: list[dict], context: RunContext) -> list[dict]:
        self._check_killed(context)
        return messages

    async def before_tool(self, tool_name: str, args: dict, context: RunContext) -> dict:
        self._check_killed(context)
        return args

    def _check_killed(self, context: RunContext) -> None:
        if context.killed:
            self._bus.publish_sync(AgentWallEvent(
                event_type=EventType.KILL_SWITCH,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={
                    "reason": context.kill_reason,
                },
            ))
            logger.warning("Run killed | run=%s reason=%s", context.run_id[:8], context.kill_reason)
            raise InterceptorError(
                f"Run has been terminated: {context.kill_reason}",
                severity="critical",
                details={"kill_reason": context.kill_reason},
            )
