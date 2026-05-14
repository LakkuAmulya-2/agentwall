"""
Tests for the upgraded compliance engine — multi-standard, article-level citations.
"""
from __future__ import annotations

import asyncio
import pytest

from agentwall.core.context import RunContext
from agentwall.core.event_bus import reset_bus
from agentwall.governance.compliance import (
    ComplianceChecker,
    ComplianceViolation,
    scan_text,
    compute_compliance_score,
    generate_compliance_report,
    format_compliance_report_text,
    check_gdpr,
    check_hipaa,
)


@pytest.fixture(autouse=True)
def fresh_bus():
    reset_bus()
    yield
    reset_bus()


# ---------------------------------------------------------------------------
# scan_text tests
# ---------------------------------------------------------------------------

class TestScanText:
    def test_clean_text_no_violations(self):
        violations = scan_text("The weather is sunny today.")
        assert len(violations) == 0

    def test_gdpr_email_detected(self):
        violations = scan_text("Contact user@example.com for details.", standards=["gdpr"])
        assert any(v.standard == "GDPR" and v.category == "personal_data_email" for v in violations)

    def test_gdpr_biometric_critical(self):
        violations = scan_text("Facial recognition scan completed.", standards=["gdpr"])
        biometric = [v for v in violations if v.category == "biometric_data"]
        assert len(biometric) > 0
        assert biometric[0].severity == "critical"

    def test_gdpr_health_data_critical(self):
        violations = scan_text("Patient diagnosis: Type 2 diabetes.", standards=["gdpr"])
        health = [v for v in violations if v.category == "health_data"]
        assert len(health) > 0
        assert health[0].severity == "critical"

    def test_gdpr_location_data_high(self):
        violations = scan_text("User GPS location: 40.7128, -74.0060", standards=["gdpr"])
        location = [v for v in violations if v.category == "location_data"]
        assert len(location) > 0
        assert location[0].severity == "high"

    def test_gdpr_automated_decision(self):
        violations = scan_text("Automated decision made based on profiling.", standards=["gdpr"])
        auto = [v for v in violations if v.category == "automated_decision"]
        assert len(auto) > 0

    def test_hipaa_ssn_critical(self):
        violations = scan_text("SSN: 123-45-6789", standards=["hipaa"])
        ssn = [v for v in violations if v.category == "ssn_phi"]
        assert len(ssn) > 0
        assert ssn[0].severity == "critical"

    def test_hipaa_medical_info_critical(self):
        violations = scan_text("Patient diagnosis: hypertension, prescription: lisinopril", standards=["hipaa"])
        medical = [v for v in violations if v.category == "medical_information"]
        assert len(medical) > 0
        assert medical[0].severity == "critical"

    def test_hipaa_mrn_detected(self):
        violations = scan_text("MRN: 12345678", standards=["hipaa"])
        mrn = [v for v in violations if v.category == "mrn_phi"]
        assert len(mrn) > 0

    def test_hipaa_breach_signal_critical(self):
        violations = scan_text("Unauthorized access to patient records detected.", standards=["hipaa"])
        breach = [v for v in violations if v.category == "breach_signal"]
        assert len(breach) > 0
        assert breach[0].severity == "critical"

    def test_soc2_credential_exposure_critical(self):
        violations = scan_text("password=mysecretpassword123", standards=["soc2"])
        cred = [v for v in violations if v.category == "credential_exposure"]
        assert len(cred) > 0
        assert cred[0].severity == "critical"

    def test_pci_dss_pan_critical(self):
        violations = scan_text("Card: 4111111111111111", standards=["pci_dss"])
        pan = [v for v in violations if v.category == "pan_exposure"]
        assert len(pan) > 0
        assert pan[0].severity == "critical"

    def test_pci_dss_cvv_critical(self):
        violations = scan_text("CVV: 123", standards=["pci_dss"])
        cvv = [v for v in violations if v.category == "cvv_exposure"]
        assert len(cvv) > 0
        assert cvv[0].severity == "critical"

    def test_eu_ai_act_biometric_surveillance_critical(self):
        violations = scan_text("Real-time biometric identification system deployed.", standards=["eu_ai_act"])
        biometric = [v for v in violations if v.category == "prohibited_biometric"]
        assert len(biometric) > 0
        assert biometric[0].severity == "critical"

    def test_eu_ai_act_social_scoring_critical(self):
        violations = scan_text("Social scoring system for citizens.", standards=["eu_ai_act"])
        scoring = [v for v in violations if v.category == "social_scoring"]
        assert len(scoring) > 0
        assert scoring[0].severity == "critical"

    def test_violations_sorted_by_severity(self):
        text = "SSN: 123-45-6789 and user@example.com and consent form"
        violations = scan_text(text, standards=["gdpr", "hipaa"])
        if len(violations) > 1:
            severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            for i in range(len(violations) - 1):
                assert severity_order[violations[i].severity] <= severity_order[violations[i+1].severity]

    def test_article_citations_present(self):
        violations = scan_text("user@example.com", standards=["gdpr"])
        for v in violations:
            assert v.article != ""
            assert "GDPR" in v.article or "HIPAA" in v.article or "SOC2" in v.article or "PCI" in v.article or "EU AI" in v.article

    def test_remediation_guidance_present(self):
        violations = scan_text("user@example.com", standards=["gdpr"])
        for v in violations:
            assert len(v.remediation) > 10

    def test_multiple_standards_simultaneously(self):
        text = "SSN: 123-45-6789, email: user@example.com, card: 4111111111111111"
        violations = scan_text(text, standards=["gdpr", "hipaa", "pci_dss"])
        standards_found = {v.standard for v in violations}
        assert len(standards_found) >= 2


# ---------------------------------------------------------------------------
# Compliance score tests
# ---------------------------------------------------------------------------

class TestComplianceScore:
    def test_no_violations_score_100(self):
        scores = compute_compliance_score([])
        for score in scores.values():
            assert score == 100

    def test_critical_violation_reduces_score_significantly(self):
        violations = [ComplianceViolation(
            standard="GDPR", article="GDPR Art.9(1)", category="biometric_data",
            severity="critical", description="test", evidence="test", remediation="test"
        )]
        scores = compute_compliance_score(violations)
        assert scores["GDPR"] < 50

    def test_low_violation_reduces_score_slightly(self):
        violations = [ComplianceViolation(
            standard="GDPR", article="GDPR Art.7", category="consent_signal",
            severity="low", description="test", evidence="test", remediation="test"
        )]
        scores = compute_compliance_score(violations)
        assert 80 <= scores["GDPR"] <= 100

    def test_score_never_below_zero(self):
        violations = [
            ComplianceViolation("GDPR", "Art.9", "cat", "critical", "d", "e", "r")
            for _ in range(10)
        ]
        scores = compute_compliance_score(violations)
        assert scores["GDPR"] >= 0


# ---------------------------------------------------------------------------
# Report generation tests
# ---------------------------------------------------------------------------

class TestReportGeneration:
    def test_generate_report_structure(self):
        ctx = RunContext(agent_id="test-agent")
        violations = scan_text("user@example.com, SSN: 123-45-6789", standards=["gdpr", "hipaa"])
        report = generate_compliance_report(violations, ctx)

        assert "report_id" in report
        assert "agent_id" in report
        assert "total_violations" in report
        assert "compliance_scores" in report
        assert "overall_score" in report
        assert "disclaimer" in report
        assert report["agent_id"] == "test-agent"

    def test_report_disclaimer_present(self):
        ctx = RunContext()
        report = generate_compliance_report([], ctx)
        assert "legal" in report["disclaimer"].lower() or "counsel" in report["disclaimer"].lower()

    def test_format_report_text(self):
        ctx = RunContext(agent_id="test")
        violations = scan_text("user@example.com", standards=["gdpr"])
        report = generate_compliance_report(violations, ctx)
        text = format_compliance_report_text(report)
        assert "AgentWall Compliance Report" in text
        assert "GDPR" in text


# ---------------------------------------------------------------------------
# ComplianceChecker class tests
# ---------------------------------------------------------------------------

class TestComplianceChecker:
    @pytest.mark.asyncio
    async def test_scan_emits_event_on_violation(self):
        checker = ComplianceChecker(standards=["gdpr"])
        ctx = RunContext(agent_id="test-agent")
        violations = await checker.scan("user@example.com", ctx, source="test")
        assert len(violations) > 0

    @pytest.mark.asyncio
    async def test_scan_clean_text_no_violations(self):
        checker = ComplianceChecker(standards=["gdpr"])
        ctx = RunContext(agent_id="test-agent")
        violations = await checker.scan("The weather is nice today.", ctx)
        assert len(violations) == 0

    @pytest.mark.asyncio
    async def test_get_report_after_scan(self):
        checker = ComplianceChecker(standards=["gdpr", "hipaa"])
        ctx = RunContext(agent_id="test-agent")
        await checker.scan("user@example.com, SSN: 123-45-6789", ctx)
        report = checker.get_report(ctx)
        assert report["total_violations"] > 0

    @pytest.mark.asyncio
    async def test_get_score_after_scan(self):
        checker = ComplianceChecker(standards=["gdpr"])
        ctx = RunContext(agent_id="test-agent")
        await checker.scan("user@example.com", ctx)
        scores = checker.get_score(ctx)
        assert "GDPR" in scores
        assert scores["GDPR"] < 100

    def test_clear_run(self):
        checker = ComplianceChecker()
        ctx = RunContext()
        checker._run_violations[ctx.run_id] = []
        checker.clear_run(ctx.run_id)
        assert ctx.run_id not in checker._run_violations

    @pytest.mark.asyncio
    async def test_critical_violation_emits_critical_event(self):
        events_received = []

        from agentwall.core.event_bus import get_bus, EventType
        bus = get_bus()
        await bus.start()

        async def capture(event):
            events_received.append(event)

        bus.subscribe(EventType.COMPLIANCE_FLAG, capture)

        checker = ComplianceChecker(standards=["hipaa"])
        ctx = RunContext(agent_id="test-agent")
        await checker.scan("SSN: 123-45-6789", ctx)

        await asyncio.sleep(0.1)
        critical_events = [e for e in events_received if e.severity == "critical"]
        assert len(critical_events) > 0

        await bus.stop()


# ---------------------------------------------------------------------------
# Backward compatibility tests
# ---------------------------------------------------------------------------

class TestBackwardCompatibility:
    def test_check_gdpr_returns_list(self):
        result = check_gdpr("user@example.com")
        assert isinstance(result, list)
        assert len(result) > 0

    def test_check_hipaa_returns_list(self):
        result = check_hipaa("SSN: 123-45-6789")
        assert isinstance(result, list)
        assert len(result) > 0

    def test_check_gdpr_clean_text(self):
        result = check_gdpr("The weather is nice.")
        assert result == []

    def test_check_hipaa_clean_text(self):
        result = check_hipaa("The weather is nice.")
        assert result == []
