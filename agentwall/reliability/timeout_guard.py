"""Per-step and total-run timeout enforcement."""
from __future__ import annotations

import asyncio
import logging

from agentwall.core.config import ReliabilityConfig
from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.reliability.timeout")


class TimeoutInterceptor(Interceptor):
    name = "timeout_guard"
    priority = 25

    def __init__(self, config: ReliabilityConfig) -> None:
        self._step_timeout = config.step_timeout_seconds
        self._total_timeout = config.total_timeout_seconds
        self._bus = get_bus()

    async def on_step_start(self, step_data: dict, context: RunContext) -> dict:
        elapsed = context.elapsed_seconds()
        if elapsed >= self._total_timeout:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.TIMEOUT,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={
                    "reason": "total_run_timeout",
                    "elapsed_s": elapsed,
                    "limit_s": self._total_timeout,
                },
            ))
            raise InterceptorError(
                f"Total run timeout exceeded: {elapsed:.1f}s > {self._total_timeout}s",
                severity="critical",
            )
        return step_data

    async def before_llm(self, messages, context: RunContext):
        elapsed = context.elapsed_seconds()
        remaining = self._total_timeout - elapsed
        if remaining <= 0:
            raise InterceptorError("Total run timeout exceeded before LLM call.", severity="critical")
        return messages
