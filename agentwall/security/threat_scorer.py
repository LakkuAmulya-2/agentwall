"""
Threat Scoring Engine — unified risk score for an agent run.

Aggregates all security signals into a single 0-100 risk score
with severity breakdown. Used by the dashboard and compliance reports.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from agentwall.core.context import RunContext


@dataclass
class ThreatScore:
    score: int                    # 0-100
    level: str                    # safe | low | medium | high | critical
    breakdown: dict[str, int]     # category → sub-score
    top_threat: str | None
    details: list[dict[str, Any]]

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "level": self.level,
            "breakdown": self.breakdown,
            "top_threat": self.top_threat,
            "details": self.details,
        }


_THREAT_WEIGHTS = {
    "prompt_injection": 40,
    "indirect_prompt_injection": 40,
    "memory_poisoning_write": 35,
    "memory_poisoning_read_blocked": 30,
    "memory_tampered": 45,
    "malicious_tool_args": 35,
    "pii_leak": 20,
    "exfiltration": 45,
    "loop": 25,
    "budget_exceeded": 15,
    "policy_violation": 20,
    "anomaly": 10,
}

_LEVELS = [
    (0, "safe"),
    (20, "low"),
    (40, "medium"),
    (65, "high"),
    (85, "critical"),
]


def score_run(ctx: RunContext) -> ThreatScore:
    """Compute a threat score from a completed RunContext."""
    breakdown: dict[str, int] = {}
    details: list[dict] = []

    for threat in ctx.threats:
        t_type = threat.get("type", "anomaly")
        weight = _THREAT_WEIGHTS.get(t_type, 10)
        breakdown[t_type] = breakdown.get(t_type, 0) + weight
        details.append({"type": t_type, "weight": weight, "details": threat.get("details", {})})

    raw_score = min(sum(breakdown.values()), 100)
    level = "safe"
    for threshold, label in _LEVELS:
        if raw_score >= threshold:
            level = label

    top = max(breakdown, key=breakdown.get) if breakdown else None

    return ThreatScore(
        score=raw_score,
        level=level,
        breakdown=breakdown,
        top_threat=top,
        details=details,
    )


def format_report(score: ThreatScore, ctx: RunContext) -> str:
    """Human-readable threat report for audit/compliance."""
    lines = [
        f"AgentWall Threat Report",
        f"{'='*40}",
        f"Agent ID  : {ctx.agent_id}",
        f"Run ID    : {ctx.run_id}",
        f"Duration  : {ctx.elapsed_seconds():.1f}s",
        f"Iterations: {ctx.iteration_count}",
        f"Tokens    : {ctx.total_tokens_used:,}",
        f"Cost      : ${ctx.total_cost_usd:.4f}",
        f"",
        f"THREAT SCORE: {score.score}/100 [{score.level.upper()}]",
        f"Top threat  : {score.top_threat or 'none'}",
        f"",
        f"Breakdown:",
    ]
    for category, pts in sorted(score.breakdown.items(), key=lambda x: -x[1]):
        lines.append(f"  {category:<35} +{pts}")
    if not score.breakdown:
        lines.append("  No threats detected — clean run.")
    return "\n".join(lines)
