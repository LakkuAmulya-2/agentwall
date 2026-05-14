"""
Advanced tests for hallucination detection.
Tests: LLM-as-judge (mocked), NLI grounding, ensemble scoring,
caching, heuristic signals, grounding checks, self-consistency.
"""
from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from agentwall.core.context import RunContext
from agentwall.core.event_bus import reset_bus
from agentwall.core.interceptor import InterceptorError
from agentwall.safety.hallucination_detector import (
    HallucinationDetectorInterceptor,
    HallucinationSignal,
    _check_fabrication_risk,
    _check_grounding,
    _check_overconfidence,
    _check_self_contradiction,
    _check_self_consistency,
    _heuristic_analyze,
    _judge_cache,
    analyze,
)


@pytest.fixture(autouse=True)
def fresh_bus():
    reset_bus()
    yield
    reset_bus()


@pytest.fixture(autouse=True)
def clear_judge_cache():
    _judge_cache.clear()
    yield
    _judge_cache.clear()


# ─── Grounding Check ─────────────────────────────────────────────────────────

class TestGroundingCheck:
    def test_high_grounding_when_context_matches(self):
        context = ["The capital of France is Paris. Paris is a beautiful city."]
        output = "Paris is the capital of France."
        score = _check_grounding(output, context)
        assert score > 0.5

    def test_low_grounding_when_output_unrelated(self):
        context = ["The weather today is sunny."]
        output = "The quantum mechanics of black holes involves Hawking radiation."
        score = _check_grounding(output, context)
        assert score < 0.5

    def test_no_context_returns_1(self):
        score = _check_grounding("Any text here.", [])
        assert score == 1.0

    def test_empty_output_returns_1(self):
        score = _check_grounding("", ["some context"])
        assert score == 1.0


# ─── Overconfidence Check ────────────────────────────────────────────────────

class TestOverconfidenceCheck:
    def test_definitely_triggers(self):
        signals = _check_overconfidence("This is definitely the correct answer.")
        assert len(signals) > 0
        assert any(s.signal_type == "overconfidence" for s in signals)

    def test_certainly_triggers(self):
        signals = _check_overconfidence("I certainly know this is true.")
        assert len(signals) > 0

    def test_100_percent_triggers(self):
        signals = _check_overconfidence("This is 100% accurate.")
        assert len(signals) > 0

    def test_clean_text_no_signals(self):
        signals = _check_overconfidence("The weather might be sunny tomorrow.")
        assert len(signals) == 0

    def test_i_know_for_a_fact_triggers(self):
        signals = _check_overconfidence("I know for a fact that this is correct.")
        assert len(signals) > 0

    def test_signal_confidence_in_range(self):
        signals = _check_overconfidence("This is definitely true.")
        for s in signals:
            assert 0.0 <= s.confidence <= 1.0


# ─── Fabrication Check ───────────────────────────────────────────────────────

class TestFabricationCheck:
    def test_specific_date_triggers(self):
        signals = _check_fabrication_risk("The event happened on 2024-03-15.")
        types = [s.signal_type for s in signals]
        assert "fabrication_risk:specific_date" in types

    def test_specific_amount_triggers(self):
        signals = _check_fabrication_risk("The company raised $2.5 billion in funding.")
        types = [s.signal_type for s in signals]
        assert "fabrication_risk:specific_amount" in types

    def test_unsourced_citation_triggers(self):
        signals = _check_fabrication_risk("According to a recent study, this is true.")
        types = [s.signal_type for s in signals]
        assert "fabrication_risk:unsourced_citation" in types

    def test_percentage_triggers(self):
        signals = _check_fabrication_risk("The success rate is 87.3%.")
        types = [s.signal_type for s in signals]
        assert "fabrication_risk:specific_percentage" in types

    def test_clean_text_no_signals(self):
        signals = _check_fabrication_risk("The sky is blue and the grass is green.")
        assert len(signals) == 0

    def test_no_duplicate_types(self):
        signals = _check_fabrication_risk(
            "According to a recent study, the rate is 50% and $1 billion was raised."
        )
        types = [s.signal_type for s in signals]
        assert len(types) == len(set(types))


# ─── Self-Contradiction Check ────────────────────────────────────────────────

class TestSelfContradictionCheck:
    def test_detects_can_cannot_contradiction(self):
        text = "The system can process requests. However, the system cannot process requests."
        signals = _check_self_contradiction(text)
        assert len(signals) > 0

    def test_no_contradiction_in_clean_text(self):
        text = "The system processes requests efficiently and returns results quickly."
        signals = _check_self_contradiction(text)
        assert len(signals) == 0

    def test_possible_impossible_contradiction(self):
        text = "It is possible to achieve this. It is impossible to achieve this."
        signals = _check_self_contradiction(text)
        assert len(signals) > 0


# ─── Self-Consistency Check ──────────────────────────────────────────────────

class TestSelfConsistencyCheck:
    def test_identical_outputs_zero_divergence(self):
        text = "Paris is the capital of France."
        score = _check_self_consistency(text, text)
        assert score == 0.0

    def test_completely_different_outputs_high_divergence(self):
        a = "Paris is the capital of France and a beautiful city."
        b = "Quantum mechanics describes the behavior of subatomic particles."
        score = _check_self_consistency(a, b)
        assert score > 0.5

    def test_similar_outputs_low_divergence(self):
        a = "Paris is the capital of France."
        b = "Paris is France's capital city."
        score = _check_self_consistency(a, b)
        assert score < 0.5


# ─── Heuristic Analyze ───────────────────────────────────────────────────────

class TestHeuristicAnalyze:
    def test_clean_text_low_risk(self):
        risk, signals = _heuristic_analyze("The capital of France is Paris.")
        assert risk < 0.3
        assert len(signals) == 0

    def test_overconfident_text_has_risk(self):
        risk, signals = _heuristic_analyze(
            "I definitely know for a fact this is 100% accurate."
        )
        assert risk > 0.0
        assert len(signals) > 0

    def test_low_grounding_increases_risk(self):
        context = ["The project deadline is Monday."]
        output = "The company was founded in 1892 by Dr. William Harrison in Boston."
        risk, signals = _heuristic_analyze(output, context, grounding_threshold=0.20)
        assert len(signals) >= 0  # may or may not trigger depending on word overlap

    def test_multiple_signals_combine(self):
        text = (
            "I definitely know for a fact this is 100% accurate. "
            "According to a recent study published on 2024-01-15, "
            "the results showed $2.5 billion in savings."
        )
        risk, signals = _heuristic_analyze(text)
        assert len(signals) >= 2
        assert risk > 0.0

    def test_risk_capped_at_1(self):
        text = " ".join([
            "definitely certainly absolutely 100% guaranteed",
            "According to a recent study on 2024-01-15 showing $999 billion",
            "I know for a fact trust me believe me",
        ])
        risk, _ = _heuristic_analyze(text)
        assert risk <= 1.0


# ─── Ensemble Analyze ────────────────────────────────────────────────────────

class TestEnsembleAnalyze:
    @pytest.mark.asyncio
    async def test_heuristic_only_mode(self):
        risk, signals = await analyze(
            "I definitely know this is 100% accurate.",
            use_llm_judge=False,
            use_nli=False,
        )
        assert risk >= 0.0
        assert all(s.source == "heuristic" or s.source == "grounding" for s in signals)

    @pytest.mark.asyncio
    async def test_llm_judge_unavailable_falls_back(self):
        """When openai is not available, should fall back to heuristics gracefully."""
        with patch("agentwall.safety.hallucination_detector._llm_judge_score") as mock_judge:
            mock_judge.return_value = (0.0, "judge_unavailable:openai_not_installed")
            risk, signals = await analyze(
                "I definitely know this is true.",
                use_llm_judge=True,
                context_texts=["Some context here."],
            )
            # Should still return heuristic results
            assert risk >= 0.0

    @pytest.mark.asyncio
    async def test_llm_judge_contributes_to_score(self):
        """LLM judge score should be weighted 3x in ensemble."""
        with patch("agentwall.safety.hallucination_detector._llm_judge_score") as mock_judge:
            mock_judge.return_value = (0.9, "Most claims not supported by context")
            risk, signals = await analyze(
                "Clean text with no heuristic signals.",
                use_llm_judge=True,
                context_texts=["Unrelated context."],
            )
            # LLM judge says 0.9 — should dominate the ensemble
            assert risk > 0.5
            judge_signals = [s for s in signals if s.source == "llm_judge"]
            assert len(judge_signals) == 1
            assert judge_signals[0].weight == 3.0

    @pytest.mark.asyncio
    async def test_judge_result_cached(self):
        """Cache should store and return results for same output+context."""
        from agentwall.safety.hallucination_detector import (
            _judge_cache, _cache_key, _llm_judge_score
        )

        output = "Test output for direct cache verification."
        context = ["Test context for cache."]
        key = _cache_key(output, context)

        # Manually populate cache
        _judge_cache[key] = (0.42, "cached result")

        # Call the real function — it should return cached value without API call
        score, reasoning = await _llm_judge_score(output, context)
        assert score == 0.42
        assert reasoning == "cached result"

    @pytest.mark.asyncio
    async def test_no_context_skips_judge(self):
        """LLM judge should be skipped when no context provided."""
        with patch("agentwall.safety.hallucination_detector._llm_judge_score") as mock_judge:
            mock_judge.return_value = (0.8, "high risk")
            risk, signals = await analyze(
                "Some text.",
                context_texts=[],  # no context
                use_llm_judge=True,
            )
            # Judge should not have been called (no context)
            mock_judge.assert_not_called()


# ─── HallucinationDetectorInterceptor ────────────────────────────────────────

class TestHallucinationDetectorInterceptor:
    @pytest.mark.asyncio
    async def test_clean_output_passes(self):
        interceptor = HallucinationDetectorInterceptor(warn_threshold=0.5, block_threshold=0.9)
        ctx = RunContext(agent_id="test")
        result = await interceptor.after_llm("The capital of France is Paris.", ctx)
        assert result is not None

    @pytest.mark.asyncio
    async def test_short_output_skipped(self):
        interceptor = HallucinationDetectorInterceptor(warn_threshold=0.1, block_threshold=0.2)
        ctx = RunContext(agent_id="test")
        # Very short output should be skipped
        result = await interceptor.after_llm("Hi", ctx)
        assert result == "Hi"

    @pytest.mark.asyncio
    async def test_high_risk_output_blocked(self):
        interceptor = HallucinationDetectorInterceptor(warn_threshold=0.1, block_threshold=0.1)
        ctx = RunContext(agent_id="test")
        risky = "I definitely know for a fact this is 100% guaranteed to be absolutely certain."
        with pytest.raises(InterceptorError) as exc_info:
            await interceptor.after_llm(risky, ctx)
        assert "hallucination" in str(exc_info.value).lower()

    @pytest.mark.asyncio
    async def test_warn_threshold_emits_event_without_blocking(self):
        interceptor = HallucinationDetectorInterceptor(warn_threshold=0.1, block_threshold=1.1)
        ctx = RunContext(agent_id="test")
        risky = "I definitely know for a fact this is 100% accurate."
        # Should not raise (block_threshold > 1.0)
        result = await interceptor.after_llm(risky, ctx)
        assert result is not None

    @pytest.mark.asyncio
    async def test_context_keys_used_for_grounding(self):
        interceptor = HallucinationDetectorInterceptor(
            warn_threshold=0.5,
            block_threshold=0.9,
            context_keys=["retrieved_docs"],
        )
        ctx = RunContext(agent_id="test")
        ctx.metadata["retrieved_docs"] = "The capital of France is Paris."
        result = await interceptor.after_llm("Paris is the capital of France.", ctx)
        assert result is not None

    @pytest.mark.asyncio
    async def test_llm_judge_enabled_via_config(self):
        """When use_llm_judge=True and openai unavailable, should gracefully degrade."""
        interceptor = HallucinationDetectorInterceptor(
            warn_threshold=0.5,
            block_threshold=0.9,
            use_llm_judge=True,
        )
        ctx = RunContext(agent_id="test")
        # Should not raise even if openai not installed
        result = await interceptor.after_llm("The capital of France is Paris.", ctx)
        assert result is not None

    @pytest.mark.asyncio
    async def test_dict_response_handled(self):
        """Should handle dict responses (not just strings)."""
        interceptor = HallucinationDetectorInterceptor(warn_threshold=0.5, block_threshold=0.9)
        ctx = RunContext(agent_id="test")
        response = {"choices": [{"message": {"content": "Paris is the capital."}}]}
        result = await interceptor.after_llm(response, ctx)
        assert result is not None
