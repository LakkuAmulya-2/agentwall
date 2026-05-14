"""
Property-based tests using Hypothesis.
Tests invariants that must hold for ALL inputs, not just specific examples.

Run: pytest tests/test_property_based.py -v
"""
from __future__ import annotations

import re
import pytest
from hypothesis import given, settings, strategies as st, assume, HealthCheck

from agentwall.security.pii_detector import detect_and_redact
from agentwall.safety.hallucination_detector import _heuristic_analyze, _check_grounding
from agentwall.governance.compliance import scan_text, compute_compliance_score
from agentwall.observability.watermark import _encode_watermark, verify_watermark, strip_watermark
from agentwall.core.context import RunContext


# ─── PII Detector Properties ─────────────────────────────────────────────────

class TestPIIDetectorProperties:
    @given(st.text(min_size=0, max_size=500))
    @settings(max_examples=200)
    def test_redacted_text_never_longer_than_original_by_much(self, text):
        """Redacted text should not be dramatically longer than original."""
        redacted, matches = detect_and_redact(text)
        # Redacted text can be longer (e.g., "123-45-6789" → "[SSN REDACTED]")
        # but should not be more than 10x longer
        if len(text) > 0:
            assert len(redacted) <= len(text) * 10 + 100

    @given(st.text(min_size=0, max_size=500))
    @settings(max_examples=200)
    def test_redact_is_idempotent(self, text):
        """Redacting twice should give same result as redacting once."""
        redacted_once, _ = detect_and_redact(text)
        redacted_twice, _ = detect_and_redact(redacted_once)
        assert redacted_once == redacted_twice

    @given(st.text(min_size=0, max_size=500))
    @settings(max_examples=200)
    def test_match_positions_are_valid(self, text):
        """All match positions should be within text bounds."""
        _, matches = detect_and_redact(text)
        for match in matches:
            assert 0 <= match.start <= len(text)
            assert 0 <= match.end <= len(text)
            assert match.start <= match.end

    @given(st.text(min_size=0, max_size=500))
    @settings(max_examples=200)
    def test_pii_types_are_known_strings(self, text):
        """All PII types should be non-empty strings."""
        _, matches = detect_and_redact(text)
        for match in matches:
            assert isinstance(match.pii_type, str)
            assert len(match.pii_type) > 0

    @given(
        st.from_regex(r'[A-Za-z][A-Za-z0-9._%+]{2,15}@[A-Za-z0-9]{2,10}\.[A-Za-z]{2,4}',
                      fullmatch=True)
    )
    @settings(max_examples=100)
    def test_email_always_detected(self, email):
        """Standard email addresses should always be detected by our PII detector."""
        _, matches = detect_and_redact(f"Contact: {email}")
        assert any(m.pii_type == "EMAIL" for m in matches)

    @given(st.text(min_size=0, max_size=500))
    @settings(max_examples=200)
    def test_no_pii_in_redacted_output_for_known_patterns(self, text):
        """After redaction, known PII patterns should not appear in output."""
        redacted, matches = detect_and_redact(text)
        for match in matches:
            # The original value should not appear in redacted text
            # (unless it's a very short value that might appear elsewhere)
            if len(match.value) >= 8:
                assert match.value not in redacted


# ─── Hallucination Detector Properties ───────────────────────────────────────

class TestHallucinationDetectorProperties:
    @given(st.text(min_size=0, max_size=1000))
    @settings(max_examples=200)
    def test_risk_score_always_in_range(self, text):
        """Risk score must always be between 0 and 1."""
        risk, signals = _heuristic_analyze(text)
        assert 0.0 <= risk <= 1.0

    @given(st.text(min_size=0, max_size=1000))
    @settings(max_examples=200)
    def test_signals_have_valid_confidence(self, text):
        """All signal confidence values must be in [0, 1]."""
        _, signals = _heuristic_analyze(text)
        for signal in signals:
            assert 0.0 <= signal.confidence <= 1.0

    @given(st.text(min_size=0, max_size=1000))
    @settings(max_examples=200)
    def test_signals_have_non_empty_type(self, text):
        """All signals must have a non-empty type string."""
        _, signals = _heuristic_analyze(text)
        for signal in signals:
            assert isinstance(signal.signal_type, str)
            assert len(signal.signal_type) > 0

    @given(
        st.text(min_size=10, max_size=500),
        st.lists(st.text(min_size=5, max_size=200), min_size=0, max_size=3),
    )
    @settings(max_examples=100)
    def test_grounding_score_in_range(self, output, context_texts):
        """Grounding score must always be in [0, 1]."""
        score = _check_grounding(output, context_texts)
        assert 0.0 <= score <= 1.0

    @given(
        st.lists(
            st.text(min_size=4, max_size=12, alphabet=st.characters(whitelist_categories=("Lu", "Ll"))),
            min_size=3,
            max_size=10,
        ).map(" ".join)
    )
    @settings(max_examples=100)
    def test_same_text_as_context_gives_high_grounding(self, text):
        """Using the output as its own context should give high grounding."""
        score = _check_grounding(text, [text])
        assert score > 0.5


# ─── Compliance Scanner Properties ───────────────────────────────────────────

class TestComplianceScannerProperties:
    @given(st.text(min_size=0, max_size=500))
    @settings(max_examples=200)
    def test_violations_have_valid_severity(self, text):
        """All violations must have a valid severity level."""
        violations = scan_text(text)
        valid_severities = {"critical", "high", "medium", "low"}
        for v in violations:
            assert v.severity in valid_severities

    @given(st.text(min_size=0, max_size=500))
    @settings(max_examples=200)
    def test_violations_have_non_empty_fields(self, text):
        """All violation fields must be non-empty strings."""
        violations = scan_text(text)
        for v in violations:
            assert isinstance(v.standard, str) and len(v.standard) > 0
            assert isinstance(v.article, str) and len(v.article) > 0
            assert isinstance(v.category, str) and len(v.category) > 0
            assert isinstance(v.description, str) and len(v.description) > 0
            assert isinstance(v.remediation, str) and len(v.remediation) > 0

    @given(st.text(min_size=0, max_size=500))
    @settings(max_examples=200)
    def test_compliance_scores_in_range(self, text):
        """All compliance scores must be between 0 and 100."""
        violations = scan_text(text)
        scores = compute_compliance_score(violations)
        for std, score in scores.items():
            assert 0 <= score <= 100

    @given(st.text(min_size=0, max_size=500))
    @settings(max_examples=200)
    def test_violations_sorted_by_severity(self, text):
        """Violations should be sorted critical → high → medium → low."""
        violations = scan_text(text)
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        for i in range(len(violations) - 1):
            assert severity_order[violations[i].severity] <= severity_order[violations[i + 1].severity]


# ─── Watermark Properties ────────────────────────────────────────────────────

class TestWatermarkProperties:
    @given(
        st.text(min_size=1, max_size=50, alphabet=st.characters(whitelist_categories=("Lu", "Ll", "Nd"), whitelist_characters="-_")),
        st.text(min_size=1, max_size=50, alphabet=st.characters(whitelist_categories=("Lu", "Ll", "Nd"), whitelist_characters="-_")),
    )
    @settings(max_examples=100)
    def test_watermark_always_verifiable(self, agent_id, run_id):
        """Any watermark we create should always verify successfully."""
        wm = _encode_watermark(agent_id, run_id)
        text = f"Some output text.\n{wm}"
        result = verify_watermark(text)
        assert result is not None
        assert result.get("verified") is True

    @given(
        st.text(min_size=1, max_size=50, alphabet=st.characters(whitelist_categories=("Lu", "Ll", "Nd"), whitelist_characters="-_")),
        st.text(min_size=1, max_size=50, alphabet=st.characters(whitelist_categories=("Lu", "Ll", "Nd"), whitelist_characters="-_")),
    )
    @settings(max_examples=100)
    def test_strip_removes_watermark(self, agent_id, run_id):
        """Stripping a watermark should remove the marker."""
        wm = _encode_watermark(agent_id, run_id)
        text = f"Content here.\n{wm}"
        stripped = strip_watermark(text)
        assert "<!-- aw:" not in stripped

    @given(st.text(min_size=0, max_size=500))
    @settings(max_examples=200)
    def test_no_watermark_returns_none(self, text):
        """Text without a watermark should return None from verify."""
        # Ensure text doesn't accidentally contain watermark marker
        assume("<!-- aw:" not in text)
        result = verify_watermark(text)
        assert result is None


# ─── RunContext Properties ────────────────────────────────────────────────────

class TestRunContextProperties:
    @given(st.text(min_size=0, max_size=100))
    @settings(max_examples=100)
    def test_elapsed_seconds_always_non_negative(self, agent_id):
        """Elapsed time should always be >= 0."""
        ctx = RunContext(agent_id=agent_id or "default")
        elapsed = ctx.elapsed_seconds()
        assert elapsed >= 0.0

    @given(
        st.text(min_size=1, max_size=50),
        st.dictionaries(st.text(min_size=1, max_size=20), st.text(min_size=0, max_size=50)),
    )
    @settings(max_examples=100)
    def test_record_tool_call_appends(self, tool_name, args):
        """Recording a tool call should always append to tool_calls list."""
        ctx = RunContext()
        initial_count = len(ctx.tool_calls)
        ctx.record_tool_call(tool_name, args)
        assert len(ctx.tool_calls) == initial_count + 1
        assert ctx.tool_calls[-1]["tool"] == tool_name

    @given(
        st.text(min_size=1, max_size=50),
        st.dictionaries(st.text(min_size=1, max_size=20), st.text(min_size=0, max_size=50)),
    )
    @settings(max_examples=100)
    def test_record_threat_appends(self, threat_type, details):
        """Recording a threat should always append to threats list."""
        ctx = RunContext()
        initial_count = len(ctx.threats)
        ctx.record_threat(threat_type, details)
        assert len(ctx.threats) == initial_count + 1
        assert ctx.threats[-1]["type"] == threat_type
