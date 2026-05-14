"""
Infinite loop detector.

Uses two complementary strategies:
1. Hard iteration cap (simple, always-on)
2. Content hash similarity — if the last N steps produced nearly-identical
   inputs, the agent is spinning. Catches semantic loops that differ only
   in whitespace or timestamps.
"""
from __future__ import annotations

import hashlib
import logging
from difflib import SequenceMatcher
from typing import Any

from agentwall.core.config import ReliabilityConfig
from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.reliability.loop")

_WINDOW = 6  # how many recent step hashes to compare


def _content_hash(data: Any) -> str:
    text = str(data) if not isinstance(data, str) else data
    return hashlib.sha256(text.encode()).hexdigest()


def _similarity(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b).ratio()


class LoopDetectorInterceptor(Interceptor):
    name = "loop_detector"
    priority = 30

    def __init__(self, config: ReliabilityConfig) -> None:
        self._max_iterations = config.max_iterations
        self._threshold = config.loop_similarity_threshold
        self._bus = get_bus()

    async def on_step_start(self, step_data: dict, context: RunContext) -> dict:
        context.iteration_count += 1

        # Hard cap
        if context.iteration_count > self._max_iterations:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.LOOP_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={
                    "reason": "max_iterations_exceeded",
                    "iteration": context.iteration_count,
                    "max": self._max_iterations,
                },
            ))
            raise InterceptorError(
                f"Agent exceeded maximum iterations ({self._max_iterations}). "
                "Possible infinite loop — execution halted.",
                severity="critical",
            )

        # Content similarity loop detection
        # Build a content sample (truncated) for SequenceMatcher comparison;
        # the hash is kept as a cheap dedup key.
        raw_text = str(step_data) if not isinstance(step_data, str) else step_data
        content_sample = raw_text[:2000]
        current_hash = _content_hash(raw_text)
        recent = context.step_hashes[-_WINDOW:]

        for entry in recent:
            # Support both old plain-string entries and new (hash, content) tuples
            if isinstance(entry, tuple):
                past_hash, past_content = entry
            else:
                past_hash, past_content = entry, entry  # legacy: compare hash string

            # Fast path: identical hash → skip SequenceMatcher
            if current_hash == past_hash:
                sim = 1.0
            else:
                sim = _similarity(content_sample, past_content)

            if sim >= self._threshold:
                await self._bus.publish(AgentWallEvent(
                    event_type=EventType.LOOP_DETECTED,
                    agent_id=context.agent_id,
                    run_id=context.run_id,
                    severity="critical",
                    payload={
                        "reason": "repeated_step_content",
                        "similarity": sim,
                        "iteration": context.iteration_count,
                    },
                ))
                logger.warning(
                    "Loop detected via content similarity | run=%s iter=%d sim=%.2f",
                    context.run_id, context.iteration_count, sim,
                )
                raise InterceptorError(
                    f"Agent loop detected: step content similarity {sim:.0%} exceeds threshold. "
                    "Agent appears to be repeating itself.",
                    severity="critical",
                    details={"similarity": sim, "iteration": context.iteration_count},
                )

        context.step_hashes.append((current_hash, content_sample))
        return step_data
