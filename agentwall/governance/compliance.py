"""
Compliance Engine — GDPR, HIPAA, SOC2, PCI-DSS, EU AI Act signal detection.

Upgrades from v1 (basic regex pattern matching) to:
1. Multi-standard support — GDPR, HIPAA, SOC2 Type II, PCI-DSS, EU AI Act 2026
2. Severity-tiered violations — critical / high / medium / low
3. Article-level citations — maps each finding to the specific regulation article
4. Remediation guidance — actionable steps for each violation type
5. Compliance score — 0-100 score per standard per run
6. Audit report generation — structured JSON + human-readable reports
7. Data residency checks — detects cross-border data transfer signals
8. Retention policy enforcement — flags data that should be deleted
9. Consent tracking — detects processing without consent signals
10. Right-to-erasure signals — detects PII that may need deletion

IMPORTANT: This module surfaces compliance SIGNALS for human review.
It does NOT replace qualified legal counsel or a formal compliance audit.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus

logger = logging.getLogger("agentwall.governance.compliance")


# ---------------------------------------------------------------------------
# Violation data model
# ---------------------------------------------------------------------------

@dataclass
class ComplianceViolation:
    standard: str               # GDPR | HIPAA | SOC2 | PCI_DSS | EU_AI_ACT
    article: str                # e.g. "GDPR Art.6", "HIPAA §164.514"
    category: str               # e.g. "pii_processing", "phi_exposure"
    severity: str               # critical | high | medium | low
    description: str
    evidence: str               # what was found
    remediation: str            # what to do about it
    source: str = "unknown"     # where in the pipeline it was found


# ---------------------------------------------------------------------------
# GDPR patterns — EU General Data Protection Regulation
# ---------------------------------------------------------------------------

_GDPR_RULES: list[tuple[re.Pattern, str, str, str, str, str]] = [
    # (pattern, article, category, severity, description, remediation)
    (
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        "GDPR Art.4(1)", "personal_data_email", "high",
        "Email address (personal data) detected in agent output",
        "Redact or pseudonymise email addresses. Ensure lawful basis under Art.6.",
    ),
    (
        re.compile(r"(?i)\b(ip\s+address|user\s+id|customer\s+id|tracking\s+id|device\s+id)\b"),
        "GDPR Art.4(1)", "online_identifier", "medium",
        "Online identifier detected — may constitute personal data",
        "Assess whether identifier links to a natural person. Apply Art.6 lawful basis.",
    ),
    (
        re.compile(r"(?i)\b(location|gps|latitude|longitude|geolocation|address)\b"),
        "GDPR Art.4(1)", "location_data", "high",
        "Location data detected — special category under GDPR",
        "Location data requires explicit consent (Art.9) or legitimate interest assessment.",
    ),
    (
        re.compile(r"(?i)\b(biometric|fingerprint|facial\s+recognition|retina|iris\s+scan)\b"),
        "GDPR Art.9(1)", "biometric_data", "critical",
        "Biometric data detected — special category requiring explicit consent",
        "Processing biometric data requires explicit consent (Art.9(2)(a)) or other Art.9 exception.",
    ),
    (
        re.compile(r"(?i)\b(health|medical|diagnosis|treatment|prescription|disability)\b"),
        "GDPR Art.9(1)", "health_data", "critical",
        "Health data detected — special category under GDPR",
        "Health data requires explicit consent or Art.9(2) exception. Notify DPO.",
    ),
    (
        re.compile(r"(?i)\b(race|ethnic|religion|political|sexual\s+orientation|trade\s+union)\b"),
        "GDPR Art.9(1)", "sensitive_category", "critical",
        "Sensitive category data detected (race/religion/political/sexual orientation)",
        "Sensitive category data requires explicit consent. Conduct DPIA (Art.35).",
    ),
    (
        re.compile(r"(?i)\b(transfer|send|export|share)\s+.{0,30}\b(eu|europe|gdpr)\b", re.I),
        "GDPR Art.44", "cross_border_transfer", "high",
        "Potential cross-border data transfer signal detected",
        "Ensure adequacy decision or appropriate safeguards (SCCs) for transfers outside EEA.",
    ),
    (
        re.compile(r"(?i)\b(delete|erase|remove)\s+.{0,20}\b(user|customer|personal)\b"),
        "GDPR Art.17", "right_to_erasure", "medium",
        "Right-to-erasure operation signal detected",
        "Ensure complete deletion across all systems including backups within 30 days.",
    ),
    (
        re.compile(r"(?i)\b(consent|opt.?in|opt.?out|permission)\b"),
        "GDPR Art.7", "consent_signal", "low",
        "Consent-related operation detected",
        "Verify consent is freely given, specific, informed, and unambiguous (Art.7).",
    ),
    (
        re.compile(r"(?i)\b(profiling|automated\s+decision|solely\s+automated)\b"),
        "GDPR Art.22", "automated_decision", "high",
        "Automated decision-making / profiling signal detected",
        "Automated decisions with legal effects require human review option (Art.22).",
    ),
]

# ---------------------------------------------------------------------------
# HIPAA patterns — Health Insurance Portability and Accountability Act
# ---------------------------------------------------------------------------

_HIPAA_RULES: list[tuple[re.Pattern, str, str, str, str, str]] = [
    (
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "HIPAA §164.514(b)(2)(i)", "ssn_phi", "critical",
        "Social Security Number detected — HIPAA PHI identifier",
        "Remove SSN from all PHI. Apply Safe Harbor de-identification (§164.514(b)).",
    ),
    (
        re.compile(r"(?i)\b(diagnosis|prognosis|treatment|prescription|medication|icd.?\d+|cpt.?\d+)\b"),
        "HIPAA §164.502", "medical_information", "critical",
        "Medical information (diagnosis/treatment/prescription) detected",
        "Ensure minimum necessary standard (§164.502(b)). Obtain valid authorization.",
    ),
    (
        re.compile(r"(?i)\b(mrn|medical\s+record\s+(number|#|no))\b"),
        "HIPAA §164.514(b)(2)(i)", "mrn_phi", "critical",
        "Medical Record Number (MRN) detected — HIPAA PHI identifier",
        "Remove MRN from outputs. Apply de-identification per §164.514.",
    ),
    (
        re.compile(r"(?i)\b(date\s+of\s+birth|dob|birthdate|birth\s+date)\b"),
        "HIPAA §164.514(b)(2)(i)", "dob_phi", "high",
        "Date of birth detected — HIPAA PHI identifier",
        "Generalise dates to year only for de-identification (§164.514(b)(2)(i)).",
    ),
    (
        re.compile(r"(?i)\b(patient\s+id|patient\s+number|member\s+id|subscriber\s+id)\b"),
        "HIPAA §164.514(b)(2)(i)", "patient_identifier", "high",
        "Patient/member identifier detected — HIPAA PHI",
        "Remove or replace patient identifiers. Use de-identified data where possible.",
    ),
    (
        re.compile(r"(?i)\b(health\s+plan|insurance\s+(number|id|policy)|beneficiary)\b"),
        "HIPAA §164.514(b)(2)(i)", "insurance_phi", "high",
        "Health plan / insurance identifier detected — HIPAA PHI",
        "Remove insurance identifiers. Ensure BAA in place with all business associates.",
    ),
    (
        re.compile(r"(?i)\b(ehr|emr|electronic\s+health\s+record|electronic\s+medical\s+record)\b"),
        "HIPAA §164.312", "ehr_access", "high",
        "EHR/EMR access signal detected",
        "Ensure audit controls (§164.312(b)) and access controls (§164.312(a)) are active.",
    ),
    (
        re.compile(r"(?i)\b(breach|unauthorized\s+access|disclosure|impermissible)\b"),
        "HIPAA §164.400", "breach_signal", "critical",
        "Potential breach or unauthorized disclosure signal detected",
        "Initiate breach assessment. Notify HHS within 60 days if breach confirmed (§164.410).",
    ),
]

# ---------------------------------------------------------------------------
# SOC2 Type II patterns
# ---------------------------------------------------------------------------

_SOC2_RULES: list[tuple[re.Pattern, str, str, str, str, str]] = [
    (
        re.compile(r"(?i)\b(password|passwd|secret|api.?key|token|credential)\s*[:=]\s*\S+"),
        "SOC2 CC6.1", "credential_exposure", "critical",
        "Credential/secret detected in agent output — SOC2 CC6.1 violation",
        "Rotate exposed credentials immediately. Implement secrets management (vault).",
    ),
    (
        re.compile(r"(?i)\b(admin|root|superuser|privileged)\s+(access|account|user|login)\b"),
        "SOC2 CC6.3", "privileged_access", "high",
        "Privileged access operation detected — SOC2 CC6.3",
        "Enforce least privilege. Log and review all privileged access (CC6.3).",
    ),
    (
        re.compile(r"(?i)\b(audit\s+log|audit\s+trail|access\s+log)\s+(disabled|off|cleared|deleted)\b"),
        "SOC2 CC7.2", "audit_log_tampering", "critical",
        "Audit log tampering signal detected — SOC2 CC7.2 violation",
        "Restore audit logging immediately. Investigate tampering. Alert security team.",
    ),
    (
        re.compile(r"(?i)\b(change\s+management|unauthorized\s+change|unapproved\s+deployment)\b"),
        "SOC2 CC8.1", "change_management", "high",
        "Unauthorized change signal detected — SOC2 CC8.1",
        "Ensure all changes go through approved change management process (CC8.1).",
    ),
    (
        re.compile(r"(?i)\b(availability|downtime|outage|sla\s+breach)\b"),
        "SOC2 A1.1", "availability_risk", "medium",
        "Availability risk signal detected — SOC2 A1.1",
        "Review availability commitments. Ensure redundancy and failover (A1.1).",
    ),
]

# ---------------------------------------------------------------------------
# PCI-DSS patterns — Payment Card Industry Data Security Standard
# ---------------------------------------------------------------------------

_PCI_DSS_RULES: list[tuple[re.Pattern, str, str, str, str, str]] = [
    (
        re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b"),
        "PCI-DSS Req.3.4", "pan_exposure", "critical",
        "Primary Account Number (PAN) detected in plaintext — PCI-DSS Req.3.4 violation",
        "Mask PAN (show only last 4 digits). Never store full PAN unencrypted (Req.3.4).",
    ),
    (
        re.compile(r"(?i)\b(cvv|cvv2|cvc|cvc2|card\s+verification)\b"),
        "PCI-DSS Req.3.2", "cvv_exposure", "critical",
        "CVV/CVC detected — PCI-DSS Req.3.2 prohibits storing CVV post-authorization",
        "Never store CVV. Remove immediately. Notify PCI QSA.",
    ),
    (
        re.compile(r"(?i)\b(cardholder\s+data|card\s+data\s+environment|cde)\b"),
        "PCI-DSS Req.1", "cde_reference", "high",
        "Cardholder Data Environment (CDE) reference detected",
        "Ensure CDE is properly scoped and segmented (Req.1). Limit access to CDE.",
    ),
]

# ---------------------------------------------------------------------------
# EU AI Act 2026 patterns
# ---------------------------------------------------------------------------

_EU_AI_ACT_RULES: list[tuple[re.Pattern, str, str, str, str, str]] = [
    (
        re.compile(r"(?i)\b(biometric\s+(identification|surveillance)|real.?time\s+biometric)\b"),
        "EU AI Act Art.5(1)(d)", "prohibited_biometric", "critical",
        "Real-time biometric identification signal — prohibited under EU AI Act Art.5",
        "Real-time biometric identification in public spaces is prohibited (Art.5(1)(d)).",
    ),
    (
        re.compile(r"(?i)\b(social\s+scoring|social\s+credit|citizen\s+scoring)\b"),
        "EU AI Act Art.5(1)(c)", "social_scoring", "critical",
        "Social scoring system signal — prohibited under EU AI Act Art.5",
        "AI-based social scoring by public authorities is prohibited (Art.5(1)(c)).",
    ),
    (
        re.compile(r"(?i)\b(subliminal|manipulat|exploit\s+(vulnerability|weakness))\b"),
        "EU AI Act Art.5(1)(a)", "manipulation", "critical",
        "Subliminal manipulation signal — prohibited under EU AI Act Art.5",
        "AI systems using subliminal techniques to manipulate behaviour are prohibited.",
    ),
    (
        re.compile(r"(?i)\b(high.?risk\s+ai|conformity\s+assessment|ce\s+marking)\b"),
        "EU AI Act Art.9", "high_risk_ai", "high",
        "High-risk AI system signal detected",
        "High-risk AI systems require conformity assessment and CE marking (Art.9, Art.43).",
    ),
    (
        re.compile(r"(?i)\b(transparency|explainability|right\s+to\s+explanation)\b"),
        "EU AI Act Art.13", "transparency_requirement", "medium",
        "AI transparency requirement signal",
        "Ensure AI system provides meaningful explanations to affected persons (Art.13).",
    ),
    (
        re.compile(r"(?i)\b(human\s+oversight|human\s+review|human\s+in\s+the\s+loop)\b"),
        "EU AI Act Art.14", "human_oversight", "low",
        "Human oversight requirement signal",
        "High-risk AI systems must enable effective human oversight (Art.14).",
    ),
]

# ---------------------------------------------------------------------------
# Compiled rule sets
# ---------------------------------------------------------------------------

_ALL_RULES: dict[str, list[tuple[re.Pattern, str, str, str, str, str]]] = {
    "gdpr": _GDPR_RULES,
    "hipaa": _HIPAA_RULES,
    "soc2": _SOC2_RULES,
    "pci_dss": _PCI_DSS_RULES,
    "eu_ai_act": _EU_AI_ACT_RULES,
}

_SEVERITY_SCORES = {"critical": 100, "high": 70, "medium": 40, "low": 15}


# ---------------------------------------------------------------------------
# Core scanning functions
# ---------------------------------------------------------------------------

def scan_text(text: str, standards: list[str] | None = None) -> list[ComplianceViolation]:
    """
    Scan text for compliance violations across specified standards.

    Args:
        text: Text to scan
        standards: List of standards to check. Defaults to all.
                   Options: 'gdpr', 'hipaa', 'soc2', 'pci_dss', 'eu_ai_act'

    Returns:
        List of ComplianceViolation objects, sorted by severity.
    """
    active_standards = [s.lower() for s in (standards or list(_ALL_RULES.keys()))]
    violations: list[ComplianceViolation] = []

    for standard in active_standards:
        rules = _ALL_RULES.get(standard, [])
        for pattern, article, category, severity, description, remediation in rules:
            match = pattern.search(text)
            if match:
                violations.append(ComplianceViolation(
                    standard=standard.upper(),
                    article=article,
                    category=category,
                    severity=severity,
                    description=description,
                    evidence=match.group(0)[:100],
                    remediation=remediation,
                ))

    # Sort by severity (critical first)
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    violations.sort(key=lambda v: severity_order.get(v.severity, 4))
    return violations


def compute_compliance_score(violations: list[ComplianceViolation]) -> dict[str, int]:
    """
    Compute a compliance score (0-100) per standard.
    100 = no violations, 0 = critical violations present.
    """
    scores: dict[str, int] = {}
    by_standard: dict[str, list[ComplianceViolation]] = {}

    for v in violations:
        by_standard.setdefault(v.standard, []).append(v)

    for standard in _ALL_RULES:
        std_upper = standard.upper()
        std_violations = by_standard.get(std_upper, [])
        if not std_violations:
            scores[std_upper] = 100
            continue
        # Deduct points based on severity
        deduction = sum(_SEVERITY_SCORES.get(v.severity, 10) for v in std_violations)
        scores[std_upper] = max(0, 100 - deduction)

    return scores


def generate_compliance_report(
    violations: list[ComplianceViolation],
    context: RunContext,
    standards: list[str] | None = None,
) -> dict:
    """
    Generate a structured compliance report for audit purposes.
    """
    scores = compute_compliance_score(violations)
    by_standard: dict[str, list[dict]] = {}

    for v in violations:
        by_standard.setdefault(v.standard, []).append({
            "article": v.article,
            "category": v.category,
            "severity": v.severity,
            "description": v.description,
            "evidence": v.evidence,
            "remediation": v.remediation,
            "source": v.source,
        })

    return {
        "report_id": f"compliance-{context.run_id[:8]}",
        "agent_id": context.agent_id,
        "run_id": context.run_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "standards_checked": standards or list(_ALL_RULES.keys()),
        "total_violations": len(violations),
        "critical_violations": sum(1 for v in violations if v.severity == "critical"),
        "high_violations": sum(1 for v in violations if v.severity == "high"),
        "compliance_scores": scores,
        "overall_score": sum(scores.values()) // max(len(scores), 1),
        "violations_by_standard": by_standard,
        "disclaimer": (
            "This report surfaces compliance signals for human review. "
            "It does NOT constitute a formal compliance audit or legal advice. "
            "Consult qualified legal counsel for compliance decisions."
        ),
    }


def format_compliance_report_text(report: dict) -> str:
    """Human-readable compliance report."""
    lines = [
        "AgentWall Compliance Report",
        "=" * 50,
        f"Report ID  : {report['report_id']}",
        f"Agent ID   : {report['agent_id']}",
        f"Generated  : {report['generated_at']}",
        f"Standards  : {', '.join(s.upper() for s in report['standards_checked'])}",
        "",
        f"OVERALL SCORE: {report['overall_score']}/100",
        f"Total violations: {report['total_violations']} "
        f"({report['critical_violations']} critical, {report['high_violations']} high)",
        "",
        "Scores by Standard:",
    ]
    for std, score in report["compliance_scores"].items():
        status = "✅" if score >= 80 else "⚠️" if score >= 50 else "❌"
        lines.append(f"  {status} {std:<12} {score}/100")

    if report["violations_by_standard"]:
        lines.append("\nViolations:")
        for std, viols in report["violations_by_standard"].items():
            lines.append(f"\n  [{std}]")
            for v in viols:
                lines.append(f"    [{v['severity'].upper()}] {v['article']}: {v['description']}")
                lines.append(f"    → Remediation: {v['remediation']}")

    lines.append(f"\n{report['disclaimer']}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Compliance checker class
# ---------------------------------------------------------------------------

class ComplianceChecker:
    """
    Production-grade compliance checker with multi-standard support.

    Usage::
        checker = ComplianceChecker(standards=["gdpr", "hipaa", "soc2"])
        await checker.scan(text, context, source="llm_output")
        report = checker.get_report(context)
    """

    def __init__(self, standards: list[str] | None = None) -> None:
        self._standards = [s.lower() for s in (standards or ["gdpr", "hipaa"])]
        self._bus = get_bus()
        self._run_violations: dict[str, list[ComplianceViolation]] = {}

    async def scan(
        self,
        text: str,
        context: RunContext,
        source: str = "unknown",
    ) -> list[ComplianceViolation]:
        """
        Scan text for compliance violations and emit events.

        Returns list of violations found.
        """
        violations = scan_text(text, self._standards)
        for v in violations:
            v.source = source

        if violations:
            # Store for report generation
            run_viols = self._run_violations.setdefault(context.run_id, [])
            run_viols.extend(violations)

            # Emit events grouped by severity
            critical = [v for v in violations if v.severity == "critical"]
            others = [v for v in violations if v.severity != "critical"]

            if critical:
                await self._bus.publish(AgentWallEvent(
                    event_type=EventType.COMPLIANCE_FLAG,
                    agent_id=context.agent_id,
                    run_id=context.run_id,
                    severity="critical",
                    payload={
                        "source": source,
                        "violations": [
                            {
                                "standard": v.standard,
                                "article": v.article,
                                "category": v.category,
                                "severity": v.severity,
                                "description": v.description,
                                "remediation": v.remediation,
                            }
                            for v in critical
                        ],
                        "scores": compute_compliance_score(violations),
                    },
                ))

            if others:
                await self._bus.publish(AgentWallEvent(
                    event_type=EventType.COMPLIANCE_FLAG,
                    agent_id=context.agent_id,
                    run_id=context.run_id,
                    severity="warning",
                    payload={
                        "source": source,
                        "violations": [
                            {
                                "standard": v.standard,
                                "article": v.article,
                                "category": v.category,
                                "severity": v.severity,
                                "description": v.description,
                            }
                            for v in others
                        ],
                    },
                ))

            logger.warning(
                "Compliance violations | run=%s source=%s count=%d critical=%d",
                context.run_id[:8], source, len(violations), len(critical),
            )

        return violations

    def get_report(self, context: RunContext) -> dict:
        """Generate a compliance report for a completed run."""
        violations = self._run_violations.get(context.run_id, [])
        return generate_compliance_report(violations, context, self._standards)

    def get_score(self, context: RunContext) -> dict[str, int]:
        """Get compliance scores for a run."""
        violations = self._run_violations.get(context.run_id, [])
        return compute_compliance_score(violations)

    def clear_run(self, run_id: str) -> None:
        """Clear stored violations for a completed run."""
        self._run_violations.pop(run_id, None)


# ---------------------------------------------------------------------------
# Convenience functions (backward compatible)
# ---------------------------------------------------------------------------

def check_gdpr(text: str) -> list[str]:
    """Quick GDPR check — returns list of category names found."""
    violations = scan_text(text, ["gdpr"])
    return [v.category for v in violations]


def check_hipaa(text: str) -> list[str]:
    """Quick HIPAA check — returns list of category names found."""
    violations = scan_text(text, ["hipaa"])
    return [v.category for v in violations]
