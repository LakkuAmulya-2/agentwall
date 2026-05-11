"""
Context Window Guard.

Research (arxiv 2025): Large tool outputs overflow LLMs' context windows,
causing task failure. Existing truncation/summarization loses critical data.

This guard:
1. Tracks total context size across a run
2. Warns when approaching model context limits
3. Detects context poisoning via size anomalies (sudden huge injections)
4. Provides smart truncation with priority-based content preservation

Common model context limits (tokens, ~4 chars/token):
  GPT-4o:        128K tokens (~512K chars)
  Claude 3.5:    200K tokens (~800K chars)
  Gemini 1.5:    1M tokens (~4M chars)
  GPT-3.5:       16K tokens (~64K chars)
"""
from __future__ import annotations

import logging
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.reliability.context")

_MODEL_LIMITS: dict[str, int] = {
    "gpt-4o": 512_000,
    "gpt-4": 512_000,
    "gpt-3.5": 64_000,
    "claude-3": 800_000,
    "claude-sonnet": 800_000,
    "claude-opus": 800_000,
    "gemini-1.5": 4_000_000,
    "gemini-pro": 128_000,
    "default": 512_000,
}


def _get_limit(model: str) -> int:
    for key, limit in _MODEL_LIMITS.items():
        if key in model.lower():
            return limit
    return _MODEL_LIMITS["default"]


def _count_chars(messages: list[dict]) -> int:
    total = 0
    for msg in messages:
        content = msg.get("content", "")
        if isinstance(content, str):
            total += len(content)
        elif isinstance(content, list):
            for block in content:
                if isinstance(block, dict):
                    total += len(str(block.get("text", "") or block.get("content", "")))
    return total


def smart_truncate(messages: list[dict], max_chars: int, keep_system: bool = True) -> list[dict]:
    """
    Truncate messages to fit within max_chars while preserving:
    1. System messages (highest priority)
    2. Most recent messages (lowest index = oldest, gets truncated first)
    """
    current_size = _count_chars(messages)
    if current_size <= max_chars:
        return messages

    result = []
    budget = max_chars

    # Always keep system messages
    system_msgs = [m for m in messages if m.get("role") == "system"]
    other_msgs = [m for m in messages if m.get("role") != "system"]

    for msg in system_msgs:
        result.append(msg)
        budget -= len(str(msg.get("content", "")))

    # Add recent messages (reverse order, newest first)
    for msg in reversed(other_msgs):
        msg_size = len(str(msg.get("content", "")))
        if budget - msg_size > 0:
            result.insert(-len(system_msgs) if system_msgs else 0, msg)
            budget -= msg_size
        else:
            # Truncate this message
            available = budget - 200
            if available > 100:
                content = str(msg.get("content", ""))[:available] + "...[truncated]"
                result.insert(0, {**msg, "content": content})
            break

    return result


class ContextGuardInterceptor(Interceptor):
    """
    Monitors context window size and prevents overflow.
    """
    name = "context_guard"
    priority = 27

    def __init__(
        self,
        model: str = "default",
        warn_pct: float = 0.75,
        block_pct: float = 0.95,
        auto_truncate: bool = True,
    ) -> None:
        self._limit = _get_limit(model)
        self._warn = int(self._limit * warn_pct)
        self._block = int(self._limit * block_pct)
        self._auto_truncate = auto_truncate
        self._bus = get_bus()

    async def before_llm(self, messages: list[dict], context: RunContext) -> list[dict]:
        size = _count_chars(messages)

        if size >= self._block:
            if self._auto_truncate:
                messages = smart_truncate(messages, self._warn)
                logger.warning("Context truncated | run=%s size=%d→%d", context.run_id[:8], size, _count_chars(messages))
                await self._bus.publish(AgentWallEvent(
                    event_type=EventType.ANOMALY_DETECTED,
                    agent_id=context.agent_id, run_id=context.run_id,
                    severity="warning",
                    payload={"threat": "context_truncated", "original_size": size, "new_size": _count_chars(messages)},
                ))
            else:
                raise InterceptorError(
                    f"Context window overflow: {size:,} chars exceeds {self._block:,} ({self._block/self._limit:.0%} of limit)",
                    severity="critical",
                )
        elif size >= self._warn:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.ANOMALY_DETECTED,
                agent_id=context.agent_id, run_id=context.run_id,
                severity="warning",
                payload={"threat": "context_near_limit", "size": size, "limit": self._limit, "pct": size / self._limit},
            ))

        return messages

    async def after_tool(self, tool_name: str, result: Any, context: RunContext) -> Any:
        """Detect unusually large tool outputs (context injection vector)."""
        result_str = str(result) if not isinstance(result, str) else result
        if len(result_str) > 100_000:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.ANOMALY_DETECTED,
                agent_id=context.agent_id, run_id=context.run_id,
                severity="warning",
                payload={"threat": "large_tool_output", "tool": tool_name, "size": len(result_str)},
            ))
        return result
