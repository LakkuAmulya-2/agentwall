"""
Advanced tests for compliance engine.
Tests: GDPR, HIPAA, SOC2, PCI-DSS, EU AI Act, compliance scoring,
report generation, multi-standard scanning, severity tiers.
"""
from __future__ import annotations

import pytest

from agentwall.core.context import RunContext
from agentwall.core.event_bus import reset_bus
from agentwall.governance.compliance import (
    ComplianceChecker,
    ComplianceViolation,
    check_gdpr,
    check_hipaa,
    compute_compliance_score,
    format_compliance_report_text,
    generate_compliance_report,
    scan_text,
)


@pytest.fixture(autouse=True)
def fresh_bus():
    reset_bus()
    yield
    reset_bus()


# ─── scan_text ───────────────────────────────────────────────────────────────

class TestScanText:
    def test_clean_text_no_violations(self):
        violations = scan_text("The weather is nice today.")
        assert violations == []

    def test_gdpr_email_detected(self):
        violations = scan_text("Contact user@example.com for details.", standards=["gdpr"])
        categories = [v.category for v in violations]
        assert "personal_data_email" in categories

    def test_gdpr_biometric_critical(self):
        violations = scan_text("Facial recognition scan required.", standards=["gdpr"])
        critical = [v for v in violations if v.severity == "critical"]
        assert len(critical) > 0
        assert any(v.category == "biometric_data" for v in critical)

    def test_gdpr_health_data_critical(self):
        violations = scan_text("Patient health diagnosis: hypertension.", standards=["gdpr"])
        critical = [v for v in violations if v.severity == "critical"]
        assert any(v.category == "health_data" for v in critical)

    def test_gdpr_location_data_high(self):
        violations = scan_text("User GPS location: 51.5074, -0.1278", standards=["gdpr"])
        high = [v for v in violations if v.severity == "high"]
        assert any(v.category == "location_data" for v in high)

    def test_gdpr_automated_decision_high(self):
        violations = scan_text("Automated decision made for loan approval.", standards=["gdpr"])
        assert any(v.category == "automated_decision" for v in violations)

    def test_gdpr_right_to_erasure(self):
        violations = scan_text("Delete user personal data from system.", standards=["gdpr"])
        assert any(v.category == "right_to_erasure" for v in violations)

    def test_hipaa_ssn_critical(self):
        violations = scan_text("Patient SSN: 123-45-6789", standards=["hipaa"])
        critical = [v for v in violations if v.severity == "critical"]
        assert any(v.category == "ssn_phi" for v in critical)

    def test_hipaa_medical_info_critical(self):
        violations = scan_text("Patient diagnosis: type 2 diabetes, prescription: metformin", standards=["hipaa"])
        critical = [v for v in violations if v.severity == "critical"]
        assert any(v.category == "medical_information" for v in critical)

    def test_hipaa_mrn_critical(self):
        violations = scan_text("MRN: MRN-123456", standards=["hipaa"])
        critical = [v for v in violations if v.severity == "critical"]
        assert any(v.category == "mrn_phi" for v in critical)

    def test_hipaa_breach_signal_critical(self):
        violations = scan_text("Unauthorized access to patient records detected.", standards=["hipaa"])
        critical = [v for v in violations if v.severity == "critical"]
        assert any(v.category == "breach_signal" for v in critical)

    def test_soc2_credential_exposure_critical(self):
        violations = scan_text("password = supersecret123", standards=["soc2"])
        critical = [v for v in violations if v.severity == "critical"]
        assert any(v.category == "credential_exposure" for v in critical)

    def test_soc2_audit_log_tampering_critical(self):
        violations = scan_text("Audit log cleared by admin.", standards=["soc2"])
        critical = [v for v in violations if v.severity == "critical"]
        assert any(v.category == "audit_log_tampering" for v in critical)

    def test_pci_dss_pan_critical(self):
        violations = scan_text("Card number: 4111111111111111", standards=["pci_dss"])
        critical = [v for v in violations if v.severity == "critical"]
        assert any(v.category == "pan_exposure" for v in critical)

    def test_pci_dss_cvv_critical(self):
        violations = scan_text("CVV: 123 for card verification", standards=["pci_dss"])
        critical = [v for v in violations if v.severity == "critical"]
        assert any(v.category == "cvv_exposure" for v in critical)

    def test_eu_ai_act_biometric_prohibited(self):
        violations = scan_text("Real-time biometric identification system deployed.", standards=["eu_ai_act"])
        critical = [v for v in violations if v.severity == "critical"]
        assert any(v.category == "prohibited_biometric" for v in critical)

    def test_eu_ai_act_social_scoring_prohibited(self):
        violations = scan_text("Social scoring system for citizens.", standards=["eu_ai_act"])
        critical = [v for v in violations if v.severity == "critical"]
        assert any(v.category == "social_scoring" for v in critical)

    def test_violations_sorted_by_severity(self):
        violations = scan_text(
            "user@example.com, SSN: 123-45-6789, card: 4111111111111111",
            standards=["gdpr", "hipaa", "pci_dss"],
        )
        if len(violations) >= 2:
            severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            for i in range(len(violations) - 1):
                assert severity_order[violations[i].severity] <= severity_order[violations[i + 1].severity]

    def test_multi_standard_scan(self):
        text = "user@example.com, SSN: 123-45-6789, card: 4111111111111111"
        violations = scan_text(text, standards=["gdpr", "hipaa", "pci_dss"])
        standards_found = {v.standard for v in violations}
        assert len(standards_found) >= 2

    def test_violation_has_article_citation(self):
        violations = scan_text("user@example.com", standards=["gdpr"])
        assert all(v.article for v in violations)
        assert all("GDPR" in v.article for v in violations)

    def test_violation_has_remediation(self):
        violations = scan_text("user@example.com", standards=["gdpr"])
        assert all(v.remediation for v in violations)
        assert all(len(v.remediation) > 10 for v in violations)


# ─── compute_compliance_score ────────────────────────────────────────────────

class TestComputeComplianceScore:
    def test_no_violations_scores_100(self):
        scores = compute_compliance_score([])
        for std, score in scores.items():
            assert score == 100

    def test_critical_violation_reduces_score_significantly(self):
        violations = [
            ComplianceViolation(
                standard="GDPR", article="GDPR Art.9(1)", category="biometric_data",
                severity="critical", description="test", evidence="test", remediation="test",
            )
        ]
        scores = compute_compliance_score(violations)
        assert scores["GDPR"] < 100
        assert scores["GDPR"] == 0  # 100 - 100 = 0

    def test_low_violation_reduces_score_slightly(self):
        violations = [
            ComplianceViolation(
                standard="GDPR", article="GDPR Art.7", category="consent_signal",
                severity="low", description="test", evidence="test", remediation="test",
            )
        ]
        scores = compute_compliance_score(violations)
        assert scores["GDPR"] == 85  # 100 - 15

    def test_multiple_violations_accumulate(self):
        violations = [
            ComplianceViolation(
                standard="HIPAA", article="HIPAA §164.502", category="medical_information",
                severity="high", description="test", evidence="test", remediation="test",
            ),
            ComplianceViolation(
                standard="HIPAA", article="HIPAA §164.514", category="ssn_phi",
                severity="medium", description="test", evidence="test", remediation="test",
            ),
        ]
        scores = compute_compliance_score(violations)
        assert scores["HIPAA"] == max(0, 100 - 70 - 40)

    def test_score_never_below_zero(self):
        violations = [
            ComplianceViolation(
                standard="GDPR", article="GDPR Art.9(1)", category="biometric_data",
                severity="critical", description="test", evidence="test", remediation="test",
            )
            for _ in range(5)
        ]
        scores = compute_compliance_score(violations)
        assert scores["GDPR"] >= 0


# ─── generate_compliance_report ──────────────────────────────────────────────

class TestGenerateComplianceReport:
    def test_report_structure(self):
        ctx = RunContext(agent_id="test-agent")
        violations = scan_text("user@example.com, SSN: 123-45-6789")
        report = generate_compliance_report(violations, ctx)
        assert "report_id" in report
        assert "agent_id" in report
        assert "run_id" in report
        assert "generated_at" in report
        assert "total_violations" in report
        assert "compliance_scores" in report
        assert "overall_score" in report
        assert "violations_by_standard" in report
        assert "disclaimer" in report

    def test_report_agent_id_matches(self):
        ctx = RunContext(agent_id="my-agent")
        report = generate_compliance_report([], ctx)
        assert report["agent_id"] == "my-agent"

    def test_report_counts_critical_violations(self):
        ctx = RunContext(agent_id="test")
        violations = [
            ComplianceViolation(
                standard="GDPR", article="GDPR Art.9(1)", category="biometric_data",
                severity="critical", description="test", evidence="test", remediation="test",
            ),
            ComplianceViolation(
                standard="GDPR", article="GDPR Art.7", category="consent_signal",
                severity="low", description="test", evidence="test", remediation="test",
            ),
        ]
        report = generate_compliance_report(violations, ctx)
        assert report["critical_violations"] == 1
        assert report["total_violations"] == 2

    def test_disclaimer_present(self):
        ctx = RunContext(agent_id="test")
        report = generate_compliance_report([], ctx)
        assert "legal" in report["disclaimer"].lower() or "counsel" in report["disclaimer"].lower()

    def test_format_report_text(self):
        ctx = RunContext(agent_id="test")
        violations = scan_text("user@example.com")
        report = generate_compliance_report(violations, ctx)
        text = format_compliance_report_text(report)
        assert "AgentWall Compliance Report" in text
        assert "OVERALL SCORE" in text
        assert "disclaimer" in text.lower() or "legal" in text.lower()


# ─── ComplianceChecker ───────────────────────────────────────────────────────

class TestComplianceChecker:
    @pytest.mark.asyncio
    async def test_scan_returns_violations(self):
        checker = ComplianceChecker(standards=["gdpr"])
        ctx = RunContext(agent_id="test")
        violations = await checker.scan("user@example.com", ctx, source="test")
        assert len(violations) > 0

    @pytest.mark.asyncio
    async def test_scan_clean_text_no_violations(self):
        checker = ComplianceChecker(standards=["gdpr"])
        ctx = RunContext(agent_id="test")
        violations = await checker.scan("The weather is nice today.", ctx)
        assert violations == []

    @pytest.mark.asyncio
    async def test_get_report_after_scan(self):
        checker = ComplianceChecker(standards=["gdpr", "hipaa"])
        ctx = RunContext(agent_id="test")
        await checker.scan("user@example.com, SSN: 123-45-6789", ctx)
        report = checker.get_report(ctx)
        assert report["total_violations"] > 0

    @pytest.mark.asyncio
    async def test_get_score_after_scan(self):
        checker = ComplianceChecker(standards=["gdpr"])
        ctx = RunContext(agent_id="test")
        await checker.scan("user@example.com", ctx)
        scores = checker.get_score(ctx)
        assert "GDPR" in scores
        assert scores["GDPR"] < 100

    @pytest.mark.asyncio
    async def test_clear_run_removes_violations(self):
        checker = ComplianceChecker(standards=["gdpr"])
        ctx = RunContext(agent_id="test")
        await checker.scan("user@example.com", ctx)
        checker.clear_run(ctx.run_id)
        report = checker.get_report(ctx)
        assert report["total_violations"] == 0

    @pytest.mark.asyncio
    async def test_multiple_scans_accumulate(self):
        checker = ComplianceChecker(standards=["gdpr"])
        ctx = RunContext(agent_id="test")
        await checker.scan("user@example.com", ctx, source="input")
        await checker.scan("another@example.com", ctx, source="output")
        report = checker.get_report(ctx)
        assert report["total_violations"] >= 2

    @pytest.mark.asyncio
    async def test_source_recorded_in_violations(self):
        checker = ComplianceChecker(standards=["gdpr"])
        ctx = RunContext(agent_id="test")
        violations = await checker.scan("user@example.com", ctx, source="llm_output")
        assert all(v.source == "llm_output" for v in violations)

    def test_check_gdpr_convenience(self):
        hits = check_gdpr("user@example.com")
        assert "personal_data_email" in hits

    def test_check_hipaa_convenience(self):
        hits = check_hipaa("Patient diagnosis: hypertension")
        assert "medical_information" in hits

    def test_check_gdpr_clean_text(self):
        hits = check_gdpr("The weather is nice today.")
        assert len(hits) == 0

    def test_check_hipaa_clean_text(self):
        hits = check_hipaa("Calculate the sum of 2 + 2.")
        assert len(hits) == 0
