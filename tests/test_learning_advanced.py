"""
Advanced tests for self-learning loop detector.
Tests: SQLite persistence, adaptive thresholds, feedback loop,
cross-session learning, anomaly scoring, feature extraction.
"""
from __future__ import annotations

import asyncio
import json
import tempfile
from pathlib import Path

import pytest

from agentwall.core.context import RunContext
from agentwall.core.event_bus import reset_bus
from agentwall.core.interceptor import InterceptorError
from agentwall.learning.loop_learner import (
    LoopLearner,
    _PatternStore,
    _LightAnomalyScorer,
    _extract_features,
)


@pytest.fixture(autouse=True)
def fresh_bus():
    reset_bus()
    yield
    reset_bus()


@pytest.fixture(autouse=True)
def reset_global_store():
    """Reset the module-level store singleton between tests."""
    import agentwall.learning.loop_learner as ll
    ll._store = None
    ll._scorers.clear()
    yield
    ll._store = None
    ll._scorers.clear()


@pytest.fixture
def tmp_db(tmp_path):
    return tmp_path / "test_learning.db"


# ─── PatternStore ────────────────────────────────────────────────────────────

class TestPatternStore:
    def test_creates_tables_on_init(self, tmp_db):
        store = _PatternStore(tmp_db)
        conn = store._connect()
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()}
        assert "step_patterns" in tables
        assert "loop_incidents" in tables
        assert "adaptive_thresholds" in tables

    def test_record_step_persists(self, tmp_db):
        store = _PatternStore(tmp_db)
        row_id = store.record_step("abc123", "agent-1", "run-1", {"content_len": 100.0})
        assert row_id > 0

    def test_count_hash_occurrences(self, tmp_db):
        store = _PatternStore(tmp_db)
        for _ in range(5):
            store.record_step("hash-x", "agent-1", "run-1", {"content_len": 50.0})
        count = store.count_hash_occurrences("hash-x", "agent-1")
        assert count == 5

    def test_count_returns_zero_for_unknown_hash(self, tmp_db):
        store = _PatternStore(tmp_db)
        count = store.count_hash_occurrences("nonexistent", "agent-1")
        assert count == 0

    def test_get_recent_features_returns_list(self, tmp_db):
        store = _PatternStore(tmp_db)
        for i in range(10):
            store.record_step(f"hash-{i}", "agent-1", "run-1", {"content_len": float(i * 10)})
        features = store.get_recent_features("agent-1", limit=5)
        assert len(features) == 5
        assert all(isinstance(f, dict) for f in features)

    def test_record_incident(self, tmp_db):
        store = _PatternStore(tmp_db)
        store.record_incident("agent-1", "run-1", "hash-x", 5, {"content_len": 100.0})
        stats = store.get_stats("agent-1")
        assert stats["total_incidents"] == 1

    def test_adaptive_threshold_default(self, tmp_db):
        store = _PatternStore(tmp_db)
        threshold = store.get_threshold("new-agent", default=3)
        assert threshold == 3

    def test_false_positive_feedback_increases_threshold(self, tmp_db):
        store = _PatternStore(tmp_db)
        store.record_step("hash-x", "agent-1", "run-1", {"content_len": 50.0})
        store.submit_feedback("hash-x", "agent-1", "false_positive")
        threshold = store.get_threshold("agent-1", default=3)
        assert threshold == 4  # increased by 1

    def test_confirmed_loop_feedback_decreases_threshold(self, tmp_db):
        store = _PatternStore(tmp_db)
        store.record_step("hash-x", "agent-1", "run-1", {"content_len": 50.0})
        # First increase threshold to 4
        store.submit_feedback("hash-x", "agent-1", "false_positive")
        # Then confirm loop — should decrease back
        store.submit_feedback("hash-x", "agent-1", "confirmed_loop")
        threshold = store.get_threshold("agent-1", default=3)
        assert threshold == 3  # back to 3

    def test_threshold_capped_at_10(self, tmp_db):
        store = _PatternStore(tmp_db)
        store.record_step("hash-x", "agent-1", "run-1", {"content_len": 50.0})
        for _ in range(15):
            store.submit_feedback("hash-x", "agent-1", "false_positive")
        threshold = store.get_threshold("agent-1", default=3)
        assert threshold <= 10

    def test_threshold_minimum_is_1(self, tmp_db):
        store = _PatternStore(tmp_db)
        store.record_step("hash-x", "agent-1", "run-1", {"content_len": 50.0})
        for _ in range(15):
            store.submit_feedback("hash-x", "agent-1", "confirmed_loop")
        threshold = store.get_threshold("agent-1", default=3)
        assert threshold >= 1

    def test_get_stats_returns_correct_counts(self, tmp_db):
        store = _PatternStore(tmp_db)
        for i in range(7):
            store.record_step(f"hash-{i}", "agent-1", "run-1", {"content_len": float(i)})
        store.record_incident("agent-1", "run-1", "hash-0", 3, {})
        stats = store.get_stats("agent-1")
        assert stats["total_steps_observed"] == 7
        assert stats["total_incidents"] == 1

    def test_persistence_across_instances(self, tmp_db):
        """Data written by one store instance is readable by another."""
        store1 = _PatternStore(tmp_db)
        store1.record_step("persistent-hash", "agent-1", "run-1", {"content_len": 42.0})

        store2 = _PatternStore(tmp_db)
        count = store2.count_hash_occurrences("persistent-hash", "agent-1")
        assert count == 1


# ─── LightAnomalyScorer ──────────────────────────────────────────────────────

class TestLightAnomalyScorer:
    def test_returns_zero_with_no_history(self):
        scorer = _LightAnomalyScorer()
        score = scorer.score({"content_len": 100.0, "tool_count": 2.0})
        assert score == 0.0

    def test_normal_sample_scores_low(self):
        scorer = _LightAnomalyScorer()
        # Add samples with natural variation
        import random
        random.seed(42)
        for i in range(20):
            scorer.add_sample({
                "content_len": 100.0 + random.uniform(-10, 10),
                "tool_count": 2.0 + random.uniform(-0.5, 0.5),
                "iteration": 5.0 + random.uniform(-1, 1),
            })
        # Score a sample within the normal range
        score = scorer.score({"content_len": 102.0, "tool_count": 2.1, "iteration": 5.2})
        assert score < 0.5

    def test_anomalous_sample_scores_high(self):
        scorer = _LightAnomalyScorer()
        # Add samples with natural variation around a baseline
        import random
        random.seed(42)
        for i in range(20):
            scorer.add_sample({
                "content_len": 100.0 + random.uniform(-10, 10),
                "tool_count": 2.0 + random.uniform(-0.5, 0.5),
                "iteration": 5.0 + random.uniform(-1, 1),
            })
        # Score a very different sample
        score = scorer.score({"content_len": 100000.0, "tool_count": 50.0, "iteration": 500.0})
        assert score > 0.3

    def test_score_is_between_0_and_1(self):
        scorer = _LightAnomalyScorer()
        for i in range(10):
            scorer.add_sample({"content_len": float(i * 10), "tool_count": float(i)})
        score = scorer.score({"content_len": 999999.0, "tool_count": 999.0})
        assert 0.0 <= score <= 1.0


# ─── Feature Extraction ──────────────────────────────────────────────────────

class TestFeatureExtraction:
    def test_extracts_all_expected_keys(self):
        ctx = RunContext(agent_id="test")
        ctx.tool_calls = [{"tool": "web_search"}, {"tool": "calculator"}]
        ctx.iteration_count = 5
        ctx.total_tokens_used = 1000
        ctx.threats = [{"type": "injection"}]
        features = _extract_features({"content": "test"}, ctx)
        assert "content_len" in features
        assert "tool_count" in features
        assert "iteration" in features
        assert "token_rate" in features
        assert "unique_tools" in features
        assert "threat_count" in features
        assert "elapsed_s" in features

    def test_all_values_are_floats(self):
        ctx = RunContext(agent_id="test")
        features = _extract_features({}, ctx)
        assert all(isinstance(v, float) for v in features.values())

    def test_unique_tools_counts_distinct(self):
        ctx = RunContext(agent_id="test")
        ctx.tool_calls = [
            {"tool": "web_search"}, {"tool": "web_search"}, {"tool": "calculator"}
        ]
        features = _extract_features({}, ctx)
        assert features["unique_tools"] == 2.0


# ─── LoopLearner Interceptor ─────────────────────────────────────────────────

class TestLoopLearnerInterceptor:
    @pytest.mark.asyncio
    async def test_first_occurrence_passes(self, tmp_db):
        learner = LoopLearner(max_similar_runs=3, db_path=tmp_db)
        ctx = RunContext(agent_id="agent-1")
        result = await learner.on_step_start({"action": "search"}, ctx)
        assert result is not None

    @pytest.mark.asyncio
    async def test_in_session_repetition_blocked(self, tmp_db):
        learner = LoopLearner(max_similar_runs=2, db_path=tmp_db)
        ctx = RunContext(agent_id="agent-1")
        step = {"action": "repeat_this"}
        await learner.on_step_start(step, ctx)
        await learner.on_step_start(step, ctx)
        with pytest.raises(InterceptorError) as exc_info:
            await learner.on_step_start(step, ctx)
        assert "loop" in str(exc_info.value).lower()

    @pytest.mark.asyncio
    async def test_different_steps_dont_trigger(self, tmp_db):
        learner = LoopLearner(max_similar_runs=2, db_path=tmp_db)
        ctx = RunContext(agent_id="agent-1")
        for i in range(10):
            await learner.on_step_start({"action": f"step_{i}"}, ctx)

    @pytest.mark.asyncio
    async def test_cross_session_pattern_detected(self, tmp_db):
        """Patterns from previous sessions should be detected in new sessions."""
        # Session 1: record many occurrences of the same hash
        learner1 = LoopLearner(max_similar_runs=3, db_path=tmp_db)
        step = {"action": "problematic_step"}
        for _ in range(10):
            ctx = RunContext(agent_id="agent-1")
            try:
                await learner1.on_step_start(step, ctx)
            except InterceptorError:
                pass

        # Session 2: same step should be flagged faster due to cross-session learning
        learner2 = LoopLearner(max_similar_runs=3, db_path=tmp_db)
        ctx2 = RunContext(agent_id="agent-1")
        # The cross-session threshold is 3x the adaptive threshold
        # With 10 past occurrences, it should trigger
        blocked = False
        for _ in range(5):
            try:
                await learner2.on_step_start(step, ctx2)
            except InterceptorError:
                blocked = True
                break
        # Should have been blocked at some point
        assert blocked

    def test_submit_feedback_updates_threshold(self, tmp_db):
        learner = LoopLearner(max_similar_runs=3, db_path=tmp_db)
        learner._store.record_step("hash-x", "agent-1", "run-1", {"content_len": 50.0})
        learner.submit_feedback("hash-x", "agent-1", "false_positive")
        threshold = learner._store.get_threshold("agent-1", default=3)
        assert threshold == 4

    def test_get_learning_stats(self, tmp_db):
        learner = LoopLearner(max_similar_runs=3, db_path=tmp_db)
        stats = learner.get_learning_stats("new-agent")
        assert "total_steps_observed" in stats
        assert "total_incidents" in stats
        assert "adaptive_threshold" in stats

    def test_reset_patterns_clears_scorer(self, tmp_db):
        from agentwall.learning.loop_learner import _scorers
        learner = LoopLearner(max_similar_runs=3, db_path=tmp_db)
        _scorers["test-agent"] = _LightAnomalyScorer()
        learner.reset_patterns("test-agent")
        assert "test-agent" not in _scorers

    @pytest.mark.asyncio
    async def test_anomaly_detection_disabled(self, tmp_db):
        """With anomaly detection disabled, only hash counting is used."""
        learner = LoopLearner(
            max_similar_runs=2,
            db_path=tmp_db,
            enable_anomaly_detection=False,
        )
        ctx = RunContext(agent_id="agent-1")
        step = {"action": "test"}
        await learner.on_step_start(step, ctx)
        await learner.on_step_start(step, ctx)
        with pytest.raises(InterceptorError):
            await learner.on_step_start(step, ctx)
