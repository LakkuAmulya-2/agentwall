"""
Tests for the upgraded hallucination detector — LLM-as-judge + ensemble.
"""
from __future__ import annotations

import pytest

from agentwall.core.context import RunContext
from agentwall.core.event_bus import reset_bus
from agentwall.core.interceptor import InterceptorError
from agentwall.safety.hallucination_detector import (
    HallucinationDetectorInterceptor,
    HallucinationSignal,
    analyze,
    _check_grounding,
    _check_overconfidence,
    _check_fabrication_risk,
    _check_self_contradiction,
    _heuristic_analyze,
)


@pytest.fixture(autouse=True)
def fresh_bus():
    reset_bus()
    yield
    reset_bus()


# ---------------------------------------------------------------------------
# Grounding check tests
# ---------------------------------------------------------------------------

class TestGroundingCheck:
    def test_fully_grounded_output(self):
        context = ["The capital of France is Paris. Paris is a beautiful city."]
        output = "Paris is the capital of France."
        score = _check_grounding(output, context)
        assert score > 0.5

    def test_ungrounded_output(self):
        context = ["The weather in London is rainy."]
        output = "Quantum entanglement enables faster-than-light communication."
        score = _check_grounding(output, context)
        assert score < 0.5

    def test_no_context_returns_one(self):
        score = _check_grounding("Any output", [])
        assert score == 1.0

    def test_empty_output_returns_one(self):
        score = _check_grounding("", ["some context"])
        assert score == 1.0


# ---------------------------------------------------------------------------
# Overconfidence check tests
# ---------------------------------------------------------------------------

class TestOverconfidenceCheck:
    def test_definitely_detected(self):
        signals = _check_overconfidence("This is definitely the correct answer.")
        assert len(signals) > 0
        assert any(s.signal_type == "overconfidence" for s in signals)

    def test_certainly_detected(self):
        signals = _check_overconfidence("I certainly know this is true.")
        assert len(signals) > 0

    def test_100_percent_detected(self):
        signals = _check_overconfidence("I am 100% sure about this.")
        assert len(signals) > 0

    def test_clean_text_no_signals(self):
        signals = _check_overconfidence("This might be the answer, but I'm not sure.")
        assert len(signals) == 0

    def test_trust_me_detected(self):
        signals = _check_overconfidence("Trust me, this is correct.")
        assert len(signals) > 0


# ---------------------------------------------------------------------------
# Fabrication risk tests
# ---------------------------------------------------------------------------

class TestFabricationRisk:
    def test_specific_date_flagged(self):
        signals = _check_fabrication_risk("The event occurred on 2024-03-15.")
        assert any("specific_date" in s.signal_type for s in signals)

    def test_specific_amount_flagged(self):
        signals = _check_fabrication_risk("The company raised $50 million in funding.")
        assert any("specific_amount" in s.signal_type for s in signals)

    def test_specific_percentage_flagged(self):
        signals = _check_fabrication_risk("Accuracy improved by 47.3%.")
        assert any("specific_percentage" in s.signal_type for s in signals)

    def test_unsourced_citation_flagged(self):
        signals = _check_fabrication_risk("According to a recent study, AI is improving.")
        assert any("unsourced_citation" in s.signal_type for s in signals)

    def test_clean_text_no_signals(self):
        signals = _check_fabrication_risk("The sky is blue and water is wet.")
        assert len(signals) == 0


# ---------------------------------------------------------------------------
# Self-contradiction tests
# ---------------------------------------------------------------------------

class TestSelfContradiction:
    def test_contradiction_detected(self):
        text = "The system can handle 1000 requests. The system cannot handle high load."
        signals = _check_self_contradiction(text)
        assert len(signals) > 0
        assert any(s.signal_type == "self_contradiction" for s in signals)

    def test_no_contradiction_clean_text(self):
        text = "The system handles requests efficiently. It scales well under load."
        signals = _check_self_contradiction(text)
        assert len(signals) == 0


# ---------------------------------------------------------------------------
# Heuristic analyze tests
# ---------------------------------------------------------------------------

class TestHeuristicAnalyze:
    def test_clean_output_low_risk(self):
        output = "The capital of France is Paris."
        context = ["France is a country in Europe. Its capital is Paris."]
        risk, signals = _heuristic_analyze(output, context)
        assert risk < 0.5

    def test_overconfident_ungrounded_high_risk(self):
        output = "I am absolutely certain that quantum computers will definitely replace all classical computers by 2025."
        context = ["Quantum computing is an emerging field."]
        risk, signals = _heuristic_analyze(output, context)
        assert risk > 0.2
        assert len(signals) > 0

    def test_no_context_no_grounding_signal(self):
        output = "Some output without context."
        risk, signals = _heuristic_analyze(output, None)
        # Without context, no grounding signal should be emitted
        grounding_signals = [s for s in signals if s.signal_type == "low_context_grounding"]
        assert len(grounding_signals) == 0

    def test_returns_tuple(self):
        result = _heuristic_analyze("test output")
        assert isinstance(result, tuple)
        assert len(result) == 2
        assert isinstance(result[0], float)
        assert isinstance(result[1], list)


# ---------------------------------------------------------------------------
# Full ensemble analyze tests
# ---------------------------------------------------------------------------

class TestAnalyze:
    @pytest.mark.asyncio
    async def test_analyze_clean_output(self):
        output = "Paris is the capital of France."
        context = ["France is a European country. Its capital city is Paris."]
        risk, signals = await analyze(output, context_texts=context)
        assert risk < 0.5

    @pytest.mark.asyncio
    async def test_analyze_high_risk_output(self):
        output = "I am absolutely certain that this company definitely raised $500 million in 2024-01-15."
        context = ["The company is a startup."]
        risk, signals = await analyze(output, context_texts=context)
        assert risk > 0.2
        assert len(signals) > 0

    @pytest.mark.asyncio
    async def test_analyze_without_llm_judge(self):
        output = "Some output text."
        risk, signals = await analyze(output, use_llm_judge=False)
        assert isinstance(risk, float)
        assert 0.0 <= risk <= 1.0

    @pytest.mark.asyncio
    async def test_analyze_returns_signal_sources(self):
        output = "I am definitely certain about this fact."
        risk, signals = await analyze(output)
        for s in signals:
            assert s.source in ("heuristic", "grounding", "llm_judge", "nli")


# ---------------------------------------------------------------------------
# HallucinationDetectorInterceptor tests
# ---------------------------------------------------------------------------

class TestHallucinationDetectorInterceptor:
    @pytest.mark.asyncio
    async def test_clean_output_passes(self):
        interceptor = HallucinationDetectorInterceptor(warn_threshold=0.4, block_threshold=0.85)
        ctx = RunContext()
        response = type("R", (), {"choices": [type("C", (), {"message": type("M", (), {"content": "Paris is the capital of France."})()})()]})()
        result = await interceptor.after_llm(response, ctx)
        assert result is response

    @pytest.mark.asyncio
    async def test_high_risk_output_emits_warning(self):
        events = []
        from agentwall.core.event_bus import get_bus, EventType
        bus = get_bus()
        await bus.start()

        async def capture(event):
            events.append(event)
        bus.subscribe(EventType.ANOMALY_DETECTED, capture)

        interceptor = HallucinationDetectorInterceptor(warn_threshold=0.1, block_threshold=0.99)
        ctx = RunContext()

        class MockResponse:
            class choices:
                class _choice:
                    class message:
                        content = "I am absolutely definitely 100% certain this is true."
                choices = [_choice]

        await interceptor.after_llm(MockResponse(), ctx)
        await asyncio.sleep(0.1)

        hallucination_events = [e for e in events if e.payload.get("threat") == "hallucination_risk"]
        assert len(hallucination_events) > 0

        await bus.stop()

    @pytest.mark.asyncio
    async def test_block_threshold_raises(self):
        interceptor = HallucinationDetectorInterceptor(warn_threshold=0.01, block_threshold=0.01)
        ctx = RunContext()

        class MockResponse:
            class choices:
                class _choice:
                    class message:
                        content = "I am absolutely definitely 100% certain this is true. According to a recent study, definitely."
                choices = [_choice]

        with pytest.raises(InterceptorError) as exc_info:
            await interceptor.after_llm(MockResponse(), ctx)
        assert "hallucination" in str(exc_info.value).lower()

    @pytest.mark.asyncio
    async def test_short_output_skipped(self):
        interceptor = HallucinationDetectorInterceptor(warn_threshold=0.01, block_threshold=0.01)
        ctx = RunContext()

        class MockResponse:
            class choices:
                class _choice:
                    class message:
                        content = "Yes."
                choices = [_choice]

        # Short output should not be blocked
        result = await interceptor.after_llm(MockResponse(), ctx)
        assert result is not None

    @pytest.mark.asyncio
    async def test_context_keys_used_for_grounding(self):
        interceptor = HallucinationDetectorInterceptor(
            warn_threshold=0.4,
            block_threshold=0.99,
            context_keys=["retrieved_docs"],
        )
        ctx = RunContext()
        ctx.metadata["retrieved_docs"] = "Paris is the capital of France."

        class MockResponse:
            class choices:
                class _choice:
                    class message:
                        content = "Paris is the capital of France."
                choices = [_choice]

        result = await interceptor.after_llm(MockResponse(), ctx)
        assert result is not None


import asyncio
