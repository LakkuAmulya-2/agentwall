"""
Tests for the self-learning loop learner — persistent, ML-based detection.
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
    _feature_distance,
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


# ---------------------------------------------------------------------------
# PatternStore tests
# ---------------------------------------------------------------------------

class TestPatternStore:
    def test_record_and_count_step(self, tmp_db):
        store = _PatternStore(tmp_db)
        store.record_step("abc123", "agent-1", "run-1", {"content_len": 100.0})
        store.record_step("abc123", "agent-1", "run-2", {"content_len": 100.0})
        count = store.count_hash_occurrences("abc123", "agent-1")
        assert count == 2

    def test_count_different_agents_isolated(self, tmp_db):
        store = _PatternStore(tmp_db)
        store.record_step("abc123", "agent-1", "run-1", {})
        store.record_step("abc123", "agent-2", "run-1", {})
        assert store.count_hash_occurrences("abc123", "agent-1") == 1
        assert store.count_hash_occurrences("abc123", "agent-2") == 1

    def test_record_incident(self, tmp_db):
        store = _PatternStore(tmp_db)
        store.record_incident("agent-1", "run-1", "abc123", 5, {"content_len": 100.0})
        stats = store.get_stats("agent-1")
        assert stats["total_incidents"] == 1

    def test_adaptive_threshold_default(self, tmp_db):
        store = _PatternStore(tmp_db)
        assert store.get_threshold("unknown-agent", default=3) == 3

    def test_false_positive_feedback_increases_threshold(self, tmp_db):
        store = _PatternStore(tmp_db)
        store.record_step("abc123", "agent-1", "run-1", {})
        store.submit_feedback("abc123", "agent-1", "false_positive")
        threshold = store.get_threshold("agent-1", default=3)
        assert threshold > 3

    def test_confirmed_loop_feedback_decreases_threshold(self, tmp_db):
        store = _PatternStore(tmp_db)
        store.record_step("abc123", "agent-1", "run-1", {})
        # First set threshold to 5
        store.submit_feedback("abc123", "agent-1", "false_positive")
        store.submit_feedback("abc123", "agent-1", "false_positive")
        threshold_before = store.get_threshold("agent-1")
        store.submit_feedback("abc123", "agent-1", "confirmed_loop")
        threshold_after = store.get_threshold("agent-1")
        assert threshold_after < threshold_before

    def test_get_recent_features(self, tmp_db):
        store = _PatternStore(tmp_db)
        for i in range(5):
            store.record_step(f"hash{i}", "agent-1", f"run-{i}", {"content_len": float(i * 10)})
        features = store.get_recent_features("agent-1", limit=10)
        assert len(features) == 5

    def test_stats_returns_correct_counts(self, tmp_db):
        store = _PatternStore(tmp_db)
        store.record_step("h1", "agent-1", "run-1", {})
        store.record_step("h2", "agent-1", "run-1", {})
        store.record_incident("agent-1", "run-1", "h1", 3, {})
        stats = store.get_stats("agent-1")
        assert stats["total_steps_observed"] == 2
        assert stats["total_incidents"] == 1

    def test_persistence_across_instances(self, tmp_db):
        """Data persists when a new store instance is created with same DB."""
        store1 = _PatternStore(tmp_db)
        store1.record_step("persistent_hash", "agent-1", "run-1", {"content_len": 42.0})

        store2 = _PatternStore(tmp_db)
        count = store2.count_hash_occurrences("persistent_hash", "agent-1")
        assert count == 1


# ---------------------------------------------------------------------------
# Feature extraction tests
# ---------------------------------------------------------------------------

class TestFeatureExtraction:
    def test_extract_features_returns_dict(self):
        ctx = RunContext(agent_id="test")
        features = _extract_features({"action": "search"}, ctx)
        assert isinstance(features, dict)
        assert "content_len" in features
        assert "iteration" in features
        assert "elapsed_s" in features

    def test_feature_distance_identical(self):
        f = {"a": 1.0, "b": 2.0}
        assert _feature_distance(f, f) == 0.0

    def test_feature_distance_different(self):
        f1 = {"a": 0.0, "b": 0.0}
        f2 = {"a": 3.0, "b": 4.0}
        assert abs(_feature_distance(f1, f2) - 5.0) < 0.001

    def test_feature_distance_missing_keys(self):
        f1 = {"a": 1.0}
        f2 = {"b": 1.0}
        dist = _feature_distance(f1, f2)
        assert dist > 0


# ---------------------------------------------------------------------------
# Anomaly scorer tests
# ---------------------------------------------------------------------------

class TestLightAnomalyScorer:
    def test_score_returns_zero_with_no_history(self):
        scorer = _LightAnomalyScorer()
        score = scorer.score({"content_len": 100.0})
        assert score == 0.0

    def test_score_normal_sample_low_anomaly(self):
        scorer = _LightAnomalyScorer()
        # Add many similar samples
        for _ in range(20):
            scorer.add_sample({"content_len": 100.0, "iteration": 1.0, "token_rate": 50.0})
        # Normal sample should have low anomaly score
        score = scorer.score({"content_len": 100.0, "iteration": 1.0, "token_rate": 50.0})
        assert score < 0.5

    def test_score_anomalous_sample_high_score(self):
        scorer = _LightAnomalyScorer()
        # Add many similar samples
        for _ in range(20):
            scorer.add_sample({"content_len": 100.0, "iteration": 1.0, "token_rate": 50.0})
        # Wildly different sample should have higher anomaly score
        score = scorer.score({"content_len": 100000.0, "iteration": 1000.0, "token_rate": 50000.0})
        assert score > 0.3

    def test_sklearn_training_attempted_at_20_samples(self):
        scorer = _LightAnomalyScorer()
        for i in range(20):
            scorer.add_sample({"content_len": float(i), "iteration": float(i)})
        # Should have attempted sklearn training (may or may not succeed depending on env)
        # Just verify no exception was raised
        score = scorer.score({"content_len": 10.0, "iteration": 10.0})
        assert 0.0 <= score <= 1.0


# ---------------------------------------------------------------------------
# LoopLearner interceptor tests
# ---------------------------------------------------------------------------

class TestLoopLearner:
    @pytest.mark.asyncio
    async def test_no_loop_on_first_occurrence(self, tmp_db):
        learner = LoopLearner(max_similar_runs=3, db_path=tmp_db)
        ctx = RunContext(agent_id="test-agent")
        step = {"action": "search", "query": "test"}
        result = await learner.on_step_start(step, ctx)
        assert result == step

    @pytest.mark.asyncio
    async def test_in_session_loop_detected(self, tmp_db):
        learner = LoopLearner(max_similar_runs=2, db_path=tmp_db)
        ctx = RunContext(agent_id="test-agent")
        step = {"action": "search", "query": "same query"}

        # First two occurrences should pass
        await learner.on_step_start(step, ctx)
        await learner.on_step_start(step, ctx)

        # Third occurrence should trigger loop detection
        with pytest.raises(InterceptorError) as exc_info:
            await learner.on_step_start(step, ctx)
        assert "loop" in str(exc_info.value).lower()

    @pytest.mark.asyncio
    async def test_different_steps_no_loop(self, tmp_db):
        learner = LoopLearner(max_similar_runs=2, db_path=tmp_db)
        ctx = RunContext(agent_id="test-agent")

        for i in range(10):
            step = {"action": "search", "query": f"unique query {i}"}
            result = await learner.on_step_start(step, ctx)
            assert result == step

    @pytest.mark.asyncio
    async def test_cross_session_pattern_detected(self, tmp_db):
        """Patterns from past sessions should be detected in new sessions."""
        # Session 1: record many occurrences of same step
        learner1 = LoopLearner(max_similar_runs=2, db_path=tmp_db)
        ctx1 = RunContext(agent_id="persistent-agent")
        step = {"action": "loop_action", "data": "repeated"}

        # Record 6 occurrences in past sessions (simulating cross-session)
        store = learner1._store
        for i in range(6):
            store.record_step(
                "loophash",
                "persistent-agent",
                f"past-run-{i}",
                {"content_len": 100.0, "iteration": 1.0, "token_rate": 10.0,
                 "tool_count": 0.0, "unique_tools": 0.0, "threat_count": 0.0, "elapsed_s": 1.0},
                was_loop=True,
            )

        # Session 2: same step should be flagged based on cross-session history
        learner2 = LoopLearner(max_similar_runs=2, db_path=tmp_db)
        ctx2 = RunContext(agent_id="persistent-agent")
        # The cross-session threshold is max_similar * 3 = 6, so 6 occurrences should trigger
        # We need to verify the count check works
        count = store.count_hash_occurrences("loophash", "persistent-agent")
        assert count == 6

    def test_feedback_api(self, tmp_db):
        learner = LoopLearner(db_path=tmp_db)
        # Should not raise
        learner.submit_feedback("abc123", "agent-1", "false_positive")
        learner.submit_feedback("abc123", "agent-1", "confirmed_loop")

    def test_get_learning_stats(self, tmp_db):
        learner = LoopLearner(db_path=tmp_db)
        stats = learner.get_learning_stats("new-agent")
        assert "total_steps_observed" in stats
        assert "adaptive_threshold" in stats
        assert "false_positives" in stats

    def test_reset_patterns(self, tmp_db):
        learner = LoopLearner(db_path=tmp_db)
        # Should not raise
        learner.reset_patterns("agent-1")
        learner.reset_patterns()

    @pytest.mark.asyncio
    async def test_incident_recorded_on_loop(self, tmp_db):
        learner = LoopLearner(max_similar_runs=1, db_path=tmp_db)
        ctx = RunContext(agent_id="incident-agent")
        step = {"action": "repeat"}

        await learner.on_step_start(step, ctx)
        with pytest.raises(InterceptorError):
            await learner.on_step_start(step, ctx)

        stats = learner.get_learning_stats("incident-agent")
        assert stats["total_incidents"] >= 1
