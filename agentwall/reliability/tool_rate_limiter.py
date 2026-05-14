"""
Global tool rate limiting — protects against DoS and resource exhaustion.

Per-agent and per-tool rate limits.
"""
from __future__ import annotations

import logging
import time
from collections import defaultdict
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.reliability.tool_rate_limiter")


class ToolRateLimiter(Interceptor):
    """Global rate limiter for tool calls."""

    name = "tool_rate_limiter"
    priority = 24  # After HITL, before policy

    def __init__(
        self,
        max_tools_per_minute_per_agent: int = 100,
        max_tools_per_minute_global: int = 1000,
        max_same_tool_per_minute: int = 30,
    ) -> None:
        self._agent_limits = max_tools_per_minute_per_agent
        self._global_limit = max_tools_per_minute_global
        self._tool_limit = max_same_tool_per_minute

        # Per-agent call tracking: {agent_id: [timestamp, ...]}
        self._agent_calls: dict[str, list[float]] = defaultdict(list)
        # Global call tracking: [timestamp, ...]
        self._global_calls: list[float] = []
        # Per-tool per-agent: {agent_id: {tool_name: [timestamp, ...]}}
        self._tool_calls: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))

        self._bus = get_bus()

    async def before_tool(self, tool_name: str, args: dict, context: RunContext) -> dict:
        now = time.time()
        window = 60.0  # 1 minute

        # 1. Check per-agent limit
        agent_calls = self._agent_calls[context.agent_id]
        agent_calls[:] = [t for t in agent_calls if now - t < window]
        agent_calls.append(now)

        if len(agent_calls) > self._agent_limits:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.RATE_LIMITED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="warning",
                payload={
                    "limiter": "agent_tool_rate",
                    "calls": len(agent_calls),
                    "limit": self._agent_limits,
                },
            ))
            raise InterceptorError(
                f"Agent {context.agent_id} exceeded tool call rate: {len(agent_calls)}/{self._agent_limits} per minute",
                severity="warning",
            )

        # 2. Check global limit
        self._global_calls[:] = [t for t in self._global_calls if now - t < window]
        self._global_calls.append(now)

        if len(self._global_calls) > self._global_limit:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.RATE_LIMITED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={
                    "limiter": "global_tool_rate",
                    "calls": len(self._global_calls),
                    "limit": self._global_limit,
                },
            ))
            raise InterceptorError(
                f"Global tool rate limit exceeded: {len(self._global_calls)}/{self._global_limit} calls per minute",
                severity="critical",
            )

        # 3. Check per-tool per-agent limit
        tool_calls = self._tool_calls[context.agent_id][tool_name]
        tool_calls[:] = [t for t in tool_calls if now - t < window]
        tool_calls.append(now)

        if len(tool_calls) > self._tool_limit:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.RATE_LIMITED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="warning",
                payload={
                    "limiter": "tool_specific_rate",
                    "tool": tool_name,
                    "calls": len(tool_calls),
                    "limit": self._tool_limit,
                },
            ))
            raise InterceptorError(
                f"Tool '{tool_name}' rate limit exceeded: {len(tool_calls)}/{self._tool_limit} calls per minute",
                severity="warning",
            )

        return args

    def get_stats(self) -> dict:
        """Return current rate limiting statistics."""
        return {
            "active_agents": len(self._agent_calls),
            "global_calls_last_minute": len(self._global_calls),
            "agents": {
                agent_id: {
                    "calls": len(calls),
                    "tools": {
                        tool: len(tool_calls)
                        for tool, tool_calls in self._tool_calls.get(agent_id, {}).items()
                    },
                }
                for agent_id, calls in self._agent_calls.items()
            },
        }
