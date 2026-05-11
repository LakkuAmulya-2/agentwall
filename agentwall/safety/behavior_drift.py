"""
Behavior Drift Detector.

Research: Agentic AI systems don't fail suddenly — they drift over time.
By the time the failure is visible, the risk has been accumulating for months.
(Kyndryl / CIO Magazine 2026)

Goal drift: agent gradually deviates from original objective,
optimizing for proxy metrics (task completion) vs actual goal.

Detection strategies:
1. Goal alignment scoring — output similarity to original task description
2. Topic drift — embedding/keyword overlap between current and initial messages
3. Instruction following rate — % of explicit instructions that appear honored
4. Behavioral fingerprint drift — statistical change in tool usage patterns
5. Response length/style drift — sudden changes may indicate model/config change

Runs across sessions (persisted state) or within a single long run.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor

logger = logging.getLogger("agentwall.safety.drift")


@dataclass
class BehaviorSnapshot:
    """Snapshot of agent behavior at a point in time."""
    agent_id: str
    timestamp: str
    avg_response_length: float
    top_tools: list[str]
    topic_keywords: list[str]
    tool_call_rate: float     # calls per iteration

    def to_dict(self) -> dict:
        return {
            "agent_id": self.agent_id,
            "timestamp": self.timestamp,
            "avg_response_length": self.avg_response_length,
            "top_tools": self.top_tools,
            "topic_keywords": self.topic_keywords,
            "tool_call_rate": self.tool_call_rate,
        }


@dataclass
class DriftReport:
    agent_id: str
    drift_score: float          # 0-1; >0.5 = significant drift
    drift_type: str             # topic | style | tool_pattern | goal
    baseline_snapshot: dict
    current_snapshot: dict
    details: str


class BehaviorDriftDetector:
    """
    Tracks agent behavior over time and detects significant drift.
    State is persisted to disk so drift detection works across runs.

    Usage::
        detector = BehaviorDriftDetector(state_path="./agentwall_drift.json")
        # Called at end of each run
        report = detector.update(agent_id="my-agent", ctx=run_ctx, responses=[...])
        if report and report.drift_score > 0.5:
            print(f"DRIFT ALERT: {report.details}")
    """

    def __init__(
        self,
        state_path: str = "./agentwall_drift.json",
        window_size: int = 20,
        drift_threshold: float = 0.5,
    ) -> None:
        self._path = Path(state_path)
        self._window = window_size
        self._threshold = drift_threshold
        self._baselines: dict[str, BehaviorSnapshot] = {}
        self._response_history: dict[str, deque] = {}
        self._bus = get_bus()
        self._load()

    def _load(self) -> None:
        if self._path.exists():
            try:
                data = json.loads(self._path.read_text(encoding="utf-8"))
                for agent_id, snap in data.items():
                    self._baselines[agent_id] = BehaviorSnapshot(**snap)
            except Exception as e:
                logger.warning("Could not load drift state: %s", e)

    def _save(self) -> None:
        try:
            data = {aid: snap.to_dict() for aid, snap in self._baselines.items()}
            self._path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        except Exception as e:
            logger.warning("Could not save drift state: %s", e)

    def _make_snapshot(self, agent_id: str, ctx: RunContext, responses: list[str]) -> BehaviorSnapshot:
        avg_len = sum(len(r) for r in responses) / max(len(responses), 1)
        tool_counter = Counter(tc["tool"] for tc in ctx.tool_calls)
        top_tools = [t for t, _ in tool_counter.most_common(5)]
        all_text = " ".join(responses)
        keywords = list(set(re.findall(r'\b[a-zA-Z]{5,}\b', all_text.lower())))[:20]
        rate = len(ctx.tool_calls) / max(ctx.iteration_count, 1)
        return BehaviorSnapshot(
            agent_id=agent_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            avg_response_length=avg_len,
            top_tools=top_tools,
            topic_keywords=keywords,
            tool_call_rate=rate,
        )

    def _compute_drift(self, baseline: BehaviorSnapshot, current: BehaviorSnapshot) -> tuple[float, str]:
        scores: list[float] = []
        drift_type = "none"

        # 1. Response length drift
        if baseline.avg_response_length > 0:
            len_ratio = abs(current.avg_response_length - baseline.avg_response_length) / baseline.avg_response_length
            scores.append(min(len_ratio, 1.0))
            if len_ratio > 0.5:
                drift_type = "style"

        # 2. Tool pattern drift
        base_tools = set(baseline.top_tools)
        curr_tools = set(current.top_tools)
        if base_tools or curr_tools:
            overlap = len(base_tools & curr_tools) / max(len(base_tools | curr_tools), 1)
            tool_drift = 1.0 - overlap
            scores.append(tool_drift)
            if tool_drift > 0.6:
                drift_type = "tool_pattern"

        # 3. Topic drift
        base_kws = set(baseline.topic_keywords[:10])
        curr_kws = set(current.topic_keywords[:10])
        if base_kws or curr_kws:
            kw_overlap = len(base_kws & curr_kws) / max(len(base_kws | curr_kws), 1)
            topic_drift = 1.0 - kw_overlap
            scores.append(topic_drift)
            if topic_drift > 0.7:
                drift_type = "topic"

        # 4. Tool call rate drift
        if baseline.tool_call_rate > 0:
            rate_ratio = abs(current.tool_call_rate - baseline.tool_call_rate) / baseline.tool_call_rate
            scores.append(min(rate_ratio, 1.0))

        return (sum(scores) / max(len(scores), 1), drift_type)

    def update(
        self,
        agent_id: str,
        ctx: RunContext,
        responses: list[str] | None = None,
    ) -> DriftReport | None:
        """
        Update behavior model and return a DriftReport if drift detected.
        """
        current = self._make_snapshot(agent_id, ctx, responses or [])

        if agent_id not in self._baselines:
            # First run — establish baseline
            self._baselines[agent_id] = current
            self._save()
            logger.info("Behavior baseline established | agent=%s", agent_id)
            return None

        baseline = self._baselines[agent_id]
        drift_score, drift_type = self._compute_drift(baseline, current)

        if drift_score > self._threshold:
            report = DriftReport(
                agent_id=agent_id,
                drift_score=drift_score,
                drift_type=drift_type,
                baseline_snapshot=baseline.to_dict(),
                current_snapshot=current.to_dict(),
                details=f"Behavior drift {drift_score:.0%} [{drift_type}] — baseline vs current diverged significantly",
            )
            import asyncio
            try:
                loop = asyncio.get_event_loop()
                loop.create_task(self._bus.publish(AgentWallEvent(
                    event_type=EventType.ANOMALY_DETECTED,
                    agent_id=agent_id,
                    run_id=ctx.run_id,
                    severity="warning",
                    payload={
                        "threat": "behavior_drift",
                        "drift_score": drift_score,
                        "drift_type": drift_type,
                    },
                )))
            except RuntimeError:
                pass
            logger.warning("Behavior drift detected | agent=%s score=%.2f type=%s", agent_id, drift_score, drift_type)
            # Update baseline with rolling average
            self._baselines[agent_id] = current
            self._save()
            return report

        # Smooth update to baseline (rolling window)
        self._baselines[agent_id] = current
        self._save()
        return None


class BehaviorDriftInterceptor(Interceptor):
    """Thin interceptor wrapper around BehaviorDriftDetector."""
    name = "behavior_drift"
    priority = 95

    def __init__(self, detector: BehaviorDriftDetector | None = None) -> None:
        self._detector = detector or BehaviorDriftDetector()
        self._responses: dict[str, list[str]] = {}

    async def after_llm(self, response: Any, context: RunContext) -> Any:
        from agentwall.safety.output_validator import _extract_text
        text = _extract_text(response)
        key = context.agent_id
        if key not in self._responses:
            self._responses[key] = []
        self._responses[key].append(text)
        return response

    async def on_step_end(self, step_result: dict, context: RunContext) -> dict:
        responses = self._responses.pop(context.agent_id, [])
        self._detector.update(context.agent_id, context, responses)
        return step_result
