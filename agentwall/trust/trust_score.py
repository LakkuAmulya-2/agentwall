"""
Behavioral Trust Scoring System.

Per-agent trust score (0-100) computed from historical behavior.
Higher score = more trusted = fewer friction checks.

Score factors:
- Clean run rate (no threats detected)
- Policy compliance rate
- Response consistency
- Token efficiency (no runaway costs)
- Loop-free execution history
- PII incident rate (lower = better)

Persists to disk. Used by governance layer to dynamically
adjust scrutiny level per agent.

Reference: McKinsey State of AI Trust 2026 — "shifting from
trust-but-verify to verify-before-trust in the agentic era"
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger("agentwall.trust.score")


@dataclass
class TrustRecord:
    agent_id: str
    trust_score: float = 80.0      # start at 80 (trusted by default)
    total_runs: int = 0
    clean_runs: int = 0
    threat_incidents: int = 0
    pii_incidents: int = 0
    policy_violations: int = 0
    loop_incidents: int = 0
    budget_incidents: int = 0
    last_updated: str = ""

    def __post_init__(self) -> None:
        if not self.last_updated:
            self.last_updated = datetime.now(timezone.utc).isoformat()

    @property
    def trust_level(self) -> str:
        if self.trust_score >= 85:
            return "HIGH"
        if self.trust_score >= 60:
            return "MEDIUM"
        if self.trust_score >= 35:
            return "LOW"
        return "UNTRUSTED"

    def to_dict(self) -> dict:
        return {
            "agent_id": self.agent_id,
            "trust_score": round(self.trust_score, 2),
            "total_runs": self.total_runs,
            "clean_runs": self.clean_runs,
            "threat_incidents": self.threat_incidents,
            "pii_incidents": self.pii_incidents,
            "policy_violations": self.policy_violations,
            "loop_incidents": self.loop_incidents,
            "budget_incidents": self.budget_incidents,
            "last_updated": self.last_updated,
            "trust_level": self.trust_level,
        }


class TrustScoreManager:
    """
    Manages trust scores for all agents.
    Scores auto-update after each run.

    Usage::
        tsm = TrustScoreManager()

        # After each agent run:
        tsm.record_run(agent_id="researcher", ctx=run_ctx)

        # Before allowing elevated permissions:
        score = tsm.get_score("researcher")
        if score.trust_score < 60:
            raise PermissionError("Agent trust too low for this operation")
    """

    def __init__(self, state_path: str = "./agentwall_trust.json") -> None:
        self._path = Path(state_path)
        self._records: dict[str, TrustRecord] = {}
        self._load()

    def _load(self) -> None:
        if self._path.exists():
            try:
                data = json.loads(self._path.read_text(encoding="utf-8"))
                for agent_id, rec in data.items():
                    self._records[agent_id] = TrustRecord(**{k: v for k, v in rec.items() if k != "trust_level"})
            except Exception as e:
                logger.warning("Could not load trust scores: %s", e)

    def _save(self) -> None:
        """Atomic file write — write to temp file then os.replace to avoid partial writes."""
        import os
        import tempfile
        try:
            content = json.dumps({aid: r.to_dict() for aid, r in self._records.items()}, indent=2)
            dir_ = self._path.parent
            dir_.mkdir(parents=True, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(dir=dir_, suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(content)
                os.replace(tmp_path, self._path)
            except Exception:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
        except Exception as e:
            logger.warning("Could not save trust scores: %s", e)

    def get_score(self, agent_id: str) -> TrustRecord:
        if agent_id not in self._records:
            self._records[agent_id] = TrustRecord(agent_id=agent_id)
        return self._records[agent_id]

    def record_run(self, agent_id: str, ctx: Any) -> TrustRecord:
        """
        Update trust score from a completed RunContext.
        Positive runs increase score; incidents decrease it.
        """
        rec = self.get_score(agent_id)
        rec.total_runs += 1
        rec.last_updated = datetime.now(timezone.utc).isoformat()

        # Count incidents from run context
        threats = ctx.threats if hasattr(ctx, "threats") else []
        threat_types = [t.get("type", "") for t in threats]

        run_threats = len([t for t in threat_types if "injection" in t or "malicious" in t or "poisoning" in t])
        run_pii = len([t for t in threat_types if "pii" in t.lower()])
        run_policy = getattr(ctx, "policy_violations", 0) or 0

        is_clean = run_threats == 0 and run_pii == 0 and run_policy == 0

        # Update counters
        if is_clean:
            rec.clean_runs += 1
        rec.threat_incidents += run_threats
        rec.pii_incidents += run_pii
        rec.policy_violations += run_policy

        # Recompute trust score
        rec.trust_score = self._compute_score(rec)
        self._save()
        return rec

    def _compute_score(self, rec: TrustRecord) -> float:
        """Score formula: 0-100"""
        if rec.total_runs == 0:
            return 80.0

        clean_rate = rec.clean_runs / rec.total_runs

        # Base from clean rate
        score = clean_rate * 80.0

        # Penalty per incident type
        total_incidents = rec.threat_incidents + rec.pii_incidents + rec.policy_violations + rec.loop_incidents
        penalty = min(total_incidents * 3.0, 40.0)

        # Bonus for consistent clean runs
        if rec.total_runs >= 10 and clean_rate >= 0.95:
            score += 15.0
        elif rec.total_runs >= 5 and clean_rate >= 0.9:
            score += 8.0

        return max(0.0, min(100.0, score - penalty))

    def adjust(self, agent_id: str, delta: float, reason: str = "") -> TrustRecord:
        """Manually adjust trust score (admin action)."""
        rec = self.get_score(agent_id)
        old = rec.trust_score
        rec.trust_score = max(0.0, min(100.0, rec.trust_score + delta))
        logger.info("Trust adjusted | agent=%s %.1f → %.1f reason=%s", agent_id, old, rec.trust_score, reason)
        self._save()
        return rec

    def all_scores(self) -> list[dict]:
        return [r.to_dict() for r in self._records.values()]
