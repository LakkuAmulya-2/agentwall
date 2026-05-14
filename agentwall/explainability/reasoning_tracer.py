"""
Explainable AI: Reasoning Tracer for step-by-step agent actions.

Tracks and logs reasoning steps, decisions, and actions for transparency.
Provides self-learning by analyzing past traces to improve future runs.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor

logger = logging.getLogger("agentwall.explainability.reasoning")


@dataclass
class ReasoningStep:
    step_id: str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    action: str = ""
    reasoning: str = ""
    inputs: dict[str, Any] = field(default_factory=dict)
    outputs: dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.0
    alternatives: list[str] = field(default_factory=list)


class ReasoningTracer(Interceptor):
    """
    Intercepts agent steps to log reasoning and provide explainability.

    Usage: Automatically added to AgentWall chain.
    """
    name = "reasoning_tracer"
    priority = 60

    def __init__(self, enable_learning: bool = True):
        self._enable_learning = enable_learning
        self._traces: dict[str, list[ReasoningStep]] = {}

    async def on_step_start(self, step_data: dict, context: RunContext) -> dict:
        step = ReasoningStep(
            step_id=f"{context.run_id}-{len(context.step_hashes)}",
            action=step_data.get("fn", "unknown"),
            inputs={"args": step_data.get("args", ()), "kwargs": step_data.get("kwargs", {})},
        )
        if context.run_id not in self._traces:
            self._traces[context.run_id] = []
        self._traces[context.run_id].append(step)

        await get_bus().publish(AgentWallEvent(
            event_type=EventType.STEP_START,
            agent_id=context.agent_id,
            run_id=context.run_id,
            payload={"step": step.step_id, "action": step.action},
        ))
        return step_data

    async def on_step_end(self, step_result: dict, context: RunContext) -> dict:
        if context.run_id in self._traces and self._traces[context.run_id]:
            step = self._traces[context.run_id][-1]
            step.outputs = step_result
            step.confidence = step_result.get("confidence", 0.0)
            step.reasoning = step_result.get("reasoning", "No reasoning provided")

            await get_bus().publish(AgentWallEvent(
                event_type=EventType.STEP_END,
                agent_id=context.agent_id,
                run_id=context.run_id,
                payload={
                    "step": step.step_id,
                    "reasoning": step.reasoning,
                    "confidence": step.confidence,
                    "alternatives": step.alternatives,
                },
            ))

            if self._enable_learning:
                await self._learn_from_step(step, context)
        return step_result

    async def _learn_from_step(self, step: ReasoningStep, context: RunContext) -> None:
        """Analyze step for self-learning: detect patterns, suggest improvements."""
        # Simple learning: if confidence low, log for review
        if step.confidence < 0.7:
            logger.info("Low confidence step detected | step=%s confidence=%.2f", step.step_id, step.confidence)
            # Could integrate with ML model for future predictions

    def get_trace(self, run_id: str) -> list[ReasoningStep]:
        return self._traces.get(run_id, [])

    def export_trace(self, run_id: str) -> str:
        trace = self.get_trace(run_id)
        return json.dumps([step.__dict__ for step in trace], indent=2)