"""
Self-Learning Loop Learner — persistent cross-session ML-based pattern detection.

Upgrades from v1 (in-memory hash counting) to:
1. SQLite-backed persistence — patterns survive restarts
2. IsolationForest anomaly detection — learns what "normal" looks like
3. Adaptive thresholds — auto-tunes based on false-positive feedback
4. Feature vectors — richer signal than raw hashes (tool sequence, token counts, timing)
5. Feedback loop — HITL approvals/rejections update the model
6. Cross-session learning — incidents from past runs inform future ones
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import sqlite3
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.learning.loop_learner")

_DB_PATH = Path("./agentwall_learning.db")


# ---------------------------------------------------------------------------
# Lightweight feature extraction (no heavy ML deps required at import time)
# ---------------------------------------------------------------------------

def _extract_features(step_data: dict, context: RunContext) -> dict[str, float]:
    """
    Extract a numeric feature vector from a step.
    Designed to work without numpy/sklearn at import time.
    """
    content = json.dumps(step_data, sort_keys=True, default=str)
    return {
        "content_len": float(len(content)),
        "tool_count": float(len(context.tool_calls)),
        "iteration": float(context.iteration_count),
        "token_rate": float(context.total_tokens_used) / max(context.elapsed_seconds(), 0.001),
        "unique_tools": float(len({c["tool"] for c in context.tool_calls})),
        "threat_count": float(len(context.threats)),
        "elapsed_s": float(context.elapsed_seconds()),
    }


def _feature_distance(a: dict[str, float], b: dict[str, float]) -> float:
    """Euclidean distance between two feature vectors (normalised)."""
    keys = set(a) | set(b)
    return math.sqrt(sum((a.get(k, 0) - b.get(k, 0)) ** 2 for k in keys))


# ---------------------------------------------------------------------------
# Persistent storage
# ---------------------------------------------------------------------------

class _PatternStore:
    """SQLite-backed store for learned patterns and incidents."""

    def __init__(self, db_path: Path = _DB_PATH) -> None:
        self._path = db_path
        self._conn: sqlite3.Connection | None = None
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(str(self._path), check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
        return self._conn

    def _init_db(self) -> None:
        conn = self._connect()
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS step_patterns (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                step_hash   TEXT NOT NULL,
                agent_id    TEXT NOT NULL,
                features    TEXT NOT NULL,          -- JSON feature vector
                was_loop    INTEGER DEFAULT 0,       -- 1 if this led to a loop
                feedback    TEXT DEFAULT 'none',     -- 'confirmed_loop' | 'false_positive' | 'none'
                created_at  REAL NOT NULL,
                run_id      TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_step_hash ON step_patterns(step_hash);
            CREATE INDEX IF NOT EXISTS idx_agent_id  ON step_patterns(agent_id);

            CREATE TABLE IF NOT EXISTS loop_incidents (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id    TEXT NOT NULL,
                run_id      TEXT NOT NULL,
                step_hash   TEXT NOT NULL,
                repeat_count INTEGER NOT NULL,
                features    TEXT NOT NULL,
                resolved_by TEXT DEFAULT 'auto',    -- 'auto' | 'human'
                created_at  REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS adaptive_thresholds (
                agent_id        TEXT PRIMARY KEY,
                max_similar     INTEGER DEFAULT 3,
                false_positives INTEGER DEFAULT 0,
                true_positives  INTEGER DEFAULT 0,
                updated_at      REAL NOT NULL
            );
        """)
        conn.commit()

    def record_step(
        self,
        step_hash: str,
        agent_id: str,
        run_id: str,
        features: dict[str, float],
        was_loop: bool = False,
    ) -> int:
        conn = self._connect()
        cur = conn.execute(
            """INSERT INTO step_patterns
               (step_hash, agent_id, features, was_loop, created_at, run_id)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (step_hash, agent_id, json.dumps(features), int(was_loop), time.time(), run_id),
        )
        conn.commit()
        return cur.lastrowid  # type: ignore[return-value]

    def count_hash_occurrences(self, step_hash: str, agent_id: str, window_runs: int = 20) -> int:
        """Count how many times this exact hash appeared in the last N runs for this agent."""
        conn = self._connect()
        row = conn.execute(
            """SELECT COUNT(*) as cnt FROM step_patterns
               WHERE step_hash = ? AND agent_id = ?
               ORDER BY created_at DESC LIMIT ?""",
            (step_hash, agent_id, window_runs),
        ).fetchone()
        return row["cnt"] if row else 0

    def get_recent_features(self, agent_id: str, limit: int = 50) -> list[dict[str, float]]:
        """Return feature vectors from recent non-loop steps for this agent."""
        conn = self._connect()
        rows = conn.execute(
            """SELECT features FROM step_patterns
               WHERE agent_id = ? AND was_loop = 0
               ORDER BY created_at DESC LIMIT ?""",
            (agent_id, limit),
        ).fetchall()
        result = []
        for row in rows:
            try:
                result.append(json.loads(row["features"]))
            except Exception:
                pass
        return result

    def record_incident(
        self,
        agent_id: str,
        run_id: str,
        step_hash: str,
        repeat_count: int,
        features: dict[str, float],
    ) -> None:
        conn = self._connect()
        conn.execute(
            """INSERT INTO loop_incidents
               (agent_id, run_id, step_hash, repeat_count, features, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (agent_id, run_id, step_hash, repeat_count, json.dumps(features), time.time()),
        )
        conn.commit()

    def submit_feedback(self, step_hash: str, agent_id: str, feedback: str) -> None:
        """
        feedback: 'confirmed_loop' | 'false_positive'
        Updates adaptive threshold for this agent.
        """
        conn = self._connect()
        # Update the most recent matching step pattern
        conn.execute(
            """UPDATE step_patterns SET feedback = ?
               WHERE id = (
                   SELECT id FROM step_patterns
                   WHERE step_hash = ? AND agent_id = ?
                   ORDER BY created_at DESC LIMIT 1
               )""",
            (feedback, step_hash, agent_id),
        )
        # Update adaptive threshold
        if feedback == "false_positive":
            conn.execute(
                """INSERT INTO adaptive_thresholds (agent_id, max_similar, false_positives, true_positives, updated_at)
                   VALUES (?, 4, 1, 0, ?)
                   ON CONFLICT(agent_id) DO UPDATE SET
                     false_positives = false_positives + 1,
                     max_similar = MIN(max_similar + 1, 10),
                     updated_at = excluded.updated_at""",
                (agent_id, time.time()),
            )
        elif feedback == "confirmed_loop":
            conn.execute(
                """INSERT INTO adaptive_thresholds (agent_id, max_similar, false_positives, true_positives, updated_at)
                   VALUES (?, 2, 0, 1, ?)
                   ON CONFLICT(agent_id) DO UPDATE SET
                     true_positives = true_positives + 1,
                     max_similar = MAX(max_similar - 1, 1),
                     updated_at = excluded.updated_at""",
                (agent_id, time.time()),
            )
        conn.commit()

    def get_threshold(self, agent_id: str, default: int = 3) -> int:
        """Return the adaptive max_similar threshold for this agent."""
        conn = self._connect()
        row = conn.execute(
            "SELECT max_similar FROM adaptive_thresholds WHERE agent_id = ?",
            (agent_id,),
        ).fetchone()
        return row["max_similar"] if row else default

    def get_stats(self, agent_id: str) -> dict:
        conn = self._connect()
        total = conn.execute(
            "SELECT COUNT(*) as cnt FROM step_patterns WHERE agent_id = ?", (agent_id,)
        ).fetchone()
        incidents = conn.execute(
            "SELECT COUNT(*) as cnt FROM loop_incidents WHERE agent_id = ?", (agent_id,)
        ).fetchone()
        threshold_row = conn.execute(
            "SELECT * FROM adaptive_thresholds WHERE agent_id = ?", (agent_id,)
        ).fetchone()
        return {
            "total_steps_observed": total["cnt"] if total else 0,
            "total_incidents": incidents["cnt"] if incidents else 0,
            "adaptive_threshold": threshold_row["max_similar"] if threshold_row else 3,
            "false_positives": threshold_row["false_positives"] if threshold_row else 0,
            "true_positives": threshold_row["true_positives"] if threshold_row else 0,
        }


# ---------------------------------------------------------------------------
# Anomaly scorer — lightweight IsolationForest-style scoring without sklearn
# ---------------------------------------------------------------------------

class _LightAnomalyScorer:
    """
    Lightweight anomaly scorer using statistical z-scores across feature dimensions.
    Falls back gracefully if sklearn is not installed.
    Uses sklearn.IsolationForest when available for higher accuracy.
    """

    def __init__(self) -> None:
        self._history: list[dict[str, float]] = []
        self._sklearn_model: Any = None
        self._sklearn_trained = False

    def add_sample(self, features: dict[str, float]) -> None:
        self._history.append(features)
        # Retrain sklearn model every 20 samples if available
        if len(self._history) % 20 == 0:
            self._try_train_sklearn()

    def _try_train_sklearn(self) -> None:
        try:
            from sklearn.ensemble import IsolationForest
            import numpy as np
            if len(self._history) < 10:
                return
            keys = sorted(self._history[0].keys())
            X = np.array([[s.get(k, 0) for k in keys] for s in self._history])
            # Skip sklearn if ALL columns have zero variance (all identical samples per feature)
            col_stds = X.std(axis=0)
            if (col_stds < 1e-10).all():
                logger.debug("Skipping IsolationForest: zero variance in all feature columns")
                return
            model = IsolationForest(contamination=0.1, random_state=42, n_estimators=50)
            model.fit(X)
            # Store score range from training data for proper normalization
            train_scores = model.score_samples(X)
            score_min = float(train_scores.min())
            score_max = float(train_scores.max())
            self._sklearn_model = (model, keys, score_min, score_max)
            self._sklearn_trained = True
            logger.debug("IsolationForest retrained on %d samples (range: [%.3f, %.3f])",
                         len(self._history), score_min, score_max)
        except ImportError:
            pass  # sklearn not installed — use z-score fallback
        except Exception as e:
            logger.debug("IsolationForest training failed: %s", e)

    def score(self, features: dict[str, float]) -> float:
        """
        Returns anomaly score 0.0–1.0 (higher = more anomalous).
        Uses IsolationForest if trained, else z-score.
        """
        if self._sklearn_trained and self._sklearn_model is not None:
            return self._sklearn_score(features)
        return self._zscore_score(features)

    def _sklearn_score(self, features: dict[str, float]) -> float:
        try:
            import numpy as np
            model, keys, score_min, score_max = self._sklearn_model
            x = np.array([[features.get(k, 0) for k in keys]])
            raw = float(model.score_samples(x)[0])
            # Normalize relative to training data range:
            # raw at score_max (most normal in training) → 0.0
            # raw well below score_min (more anomalous than training) → approaches 1.0
            score_range = score_max - score_min
            if score_range < 1e-10:
                return 0.0
            # Map: score_max → 0.0, score_min → 0.5, score_min - range → 1.0
            normalised = (score_max - raw) / (score_range * 2.0)
            return max(0.0, min(1.0, normalised))
        except Exception:
            return self._zscore_score(features)

    def _zscore_score(self, features: dict[str, float]) -> float:
        """Z-score based anomaly detection across all feature dimensions."""
        if len(self._history) < 5:
            return 0.0
        scores = []
        for key, value in features.items():
            vals = [s.get(key, 0) for s in self._history]
            mean = sum(vals) / len(vals)
            variance = sum((v - mean) ** 2 for v in vals) / len(vals)
            std = variance ** 0.5 if variance > 0 else 0
            if std > 0:
                z = abs(value - mean) / std
                scores.append(min(z / 5.0, 1.0))  # normalise: z=5 → score=1.0
            elif abs(value - mean) > 0:
                # std=0 but value differs from mean → definitely anomalous
                scores.append(1.0)
        return sum(scores) / len(scores) if scores else 0.0


# ---------------------------------------------------------------------------
# Main interceptor
# ---------------------------------------------------------------------------

# Module-level store and scorer (shared across instances for cross-session learning)
_store: _PatternStore | None = None
_scorers: dict[str, _LightAnomalyScorer] = defaultdict(_LightAnomalyScorer)


def _get_store(db_path: Path = _DB_PATH) -> _PatternStore:
    global _store
    if _store is None:
        _store = _PatternStore(db_path)
    return _store


class LoopLearner(Interceptor):
    """
    Production-grade self-learning loop detector.

    Features:
    - Persistent SQLite storage — learns across restarts
    - IsolationForest anomaly detection (sklearn) with z-score fallback
    - Adaptive thresholds per agent — auto-tunes from feedback
    - Rich feature vectors — not just hash counting
    - Feedback API — HITL can mark false positives to improve accuracy
    - Cross-session learning — past incidents inform future runs
    """

    name = "loop_learner"
    priority = 24  # Before standard loop detector

    def __init__(
        self,
        max_similar_runs: int = 3,
        anomaly_threshold: float = 0.75,
        db_path: Path | str = _DB_PATH,
        enable_anomaly_detection: bool = True,
    ) -> None:
        self._default_max_similar = max_similar_runs
        self._anomaly_threshold = anomaly_threshold
        self._db_path = Path(db_path)
        self._enable_anomaly = enable_anomaly_detection
        self._store = _get_store(self._db_path)

    def _get_scorer(self, agent_id: str) -> _LightAnomalyScorer:
        scorer = _scorers[agent_id]
        # Seed scorer with historical data on first use
        if not scorer._history:
            historical = self._store.get_recent_features(agent_id, limit=100)
            for feat in historical:
                scorer.add_sample(feat)
        return scorer

    async def on_step_start(self, step_data: dict, context: RunContext) -> dict:
        step_hash = hashlib.sha256(
            json.dumps(step_data, sort_keys=True, default=str).encode()
        ).hexdigest()[:16]

        features = _extract_features(step_data, context)
        agent_id = context.agent_id
        run_id = context.run_id

        # ── 1. Persistent cross-session hash frequency check ──────────────
        adaptive_threshold = self._store.get_threshold(agent_id, self._default_max_similar)
        cross_session_count = self._store.count_hash_occurrences(step_hash, agent_id)

        # ── 2. In-session hash count ───────────────────────────────────────
        context.step_hashes.append(step_hash)
        in_session_count = context.step_hashes.count(step_hash)

        # ── 3. Anomaly score from ML model ────────────────────────────────
        anomaly_score = 0.0
        if self._enable_anomaly:
            scorer = self._get_scorer(agent_id)
            anomaly_score = scorer.score(features)
            scorer.add_sample(features)

        # ── 4. Record step in persistent store ────────────────────────────
        is_loop = in_session_count > adaptive_threshold or cross_session_count > adaptive_threshold * 3
        self._store.record_step(step_hash, agent_id, run_id, features, was_loop=is_loop)

        # ── 5. Trigger on in-session repetition ───────────────────────────
        if in_session_count > adaptive_threshold:
            await self._emit_and_raise(
                context, step_hash, in_session_count, anomaly_score,
                reason="in_session_repetition",
                detail=f"Step hash {step_hash} repeated {in_session_count}x in this session "
                       f"(adaptive threshold: {adaptive_threshold})",
            )

        # ── 6. Trigger on cross-session pattern ───────────────────────────
        if cross_session_count > adaptive_threshold * 3:
            await self._emit_and_raise(
                context, step_hash, cross_session_count, anomaly_score,
                reason="cross_session_pattern",
                detail=f"Step hash {step_hash} seen {cross_session_count}x across past sessions — "
                       f"learned loop pattern for agent '{agent_id}'",
            )

        # ── 7. Anomaly-only warning (high anomaly but not yet a loop) ─────
        if anomaly_score >= self._anomaly_threshold and in_session_count > 1:
            await get_bus().publish(AgentWallEvent(
                event_type=EventType.ANOMALY_DETECTED,
                agent_id=agent_id,
                run_id=run_id,
                severity="warning",
                payload={
                    "threat": "anomalous_step_pattern",
                    "step_hash": step_hash,
                    "anomaly_score": round(anomaly_score, 3),
                    "in_session_count": in_session_count,
                    "features": features,
                },
            ))

        return step_data

    async def _emit_and_raise(
        self,
        context: RunContext,
        step_hash: str,
        count: int,
        anomaly_score: float,
        reason: str,
        detail: str,
    ) -> None:
        self._store.record_incident(
            agent_id=context.agent_id,
            run_id=context.run_id,
            step_hash=step_hash,
            repeat_count=count,
            features=_extract_features({}, context),
        )
        await get_bus().publish(AgentWallEvent(
            event_type=EventType.LOOP_DETECTED,
            agent_id=context.agent_id,
            run_id=context.run_id,
            severity="critical",
            payload={
                "reason": reason,
                "step_hash": step_hash,
                "count": count,
                "anomaly_score": round(anomaly_score, 3),
                "detail": detail,
            },
        ))
        raise InterceptorError(
            f"[LoopLearner] {detail}",
            severity="critical",
            details={"step_hash": step_hash, "count": count, "anomaly_score": anomaly_score},
        )

    # ------------------------------------------------------------------
    # Public API for feedback loop
    # ------------------------------------------------------------------

    def submit_feedback(self, step_hash: str, agent_id: str, feedback: str) -> None:
        """
        Submit human feedback to improve future detection accuracy.

        Args:
            step_hash: The step hash that was flagged
            agent_id: The agent that was flagged
            feedback: 'confirmed_loop' | 'false_positive'

        Example::
            loop_learner.submit_feedback(
                step_hash="abc123",
                agent_id="my-agent",
                feedback="false_positive"
            )
        """
        self._store.submit_feedback(step_hash, agent_id, feedback)
        logger.info("Feedback recorded | agent=%s hash=%s feedback=%s", agent_id, step_hash, feedback)

    def get_learning_stats(self, agent_id: str) -> dict:
        """Return learning statistics for an agent."""
        return self._store.get_stats(agent_id)

    def reset_patterns(self, agent_id: str | None = None) -> None:
        """Reset in-memory scorer (does NOT delete persistent DB records)."""
        if agent_id:
            _scorers.pop(agent_id, None)
        else:
            _scorers.clear()
