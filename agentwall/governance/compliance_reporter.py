"""
Enterprise compliance report generator — GDPR, SOC2, HIPAA compliant.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

logger = logging.getLogger("agentwall.governance.compliance_reporter")


@dataclass
class ComplianceViolation:
    """A single compliance violation."""
    violation_id: str
    standard: str  # gdpr, hipaa, soc2, etc.
    severity: str  # critical, high, medium, low
    agent_id: str
    run_id: str
    timestamp: str
    description: str
    remediation: str
    evidence: dict[str, Any]


@dataclass
class ComplianceReport:
    """Full compliance report."""
    report_id: str
    generated_at: str
    standards_audited: list[str]
    organization: str
    reporting_period_start: str
    reporting_period_end: str
    total_violations: int
    violations_by_severity: dict[str, int]
    violations_by_standard: dict[str, int]
    violations_by_agent: dict[str, int]
    violations: list[dict[str, Any]]
    risk_score: float  # 0-100; higher is worse
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, default=str)


class ComplianceReportGenerator:
    """Generate production-grade compliance reports."""

    def __init__(self, organization: str = "AgentWall Customer") -> None:
        self._organization = organization

        # Standard-specific rules and checks
        self._rules = {
            "gdpr": {
                "description": "GDPR (General Data Protection Regulation)",
                "violations": {
                    "security.pii": "PII exposure without consent",
                    "taint_exfiltration_block": "Attempted data exfiltration",
                    "unauthorized_data_access": "Unauthorized personal data access",
                },
            },
            "hipaa": {
                "description": "HIPAA (Health Insurance Portability and Accountability Act)",
                "violations": {
                    "security.pii": "PHI (Protected Health Information) exposure",
                    "unauthorized_data_access": "Unauthorized PHI access",
                    "audit_log_tamper": "Audit log tampering detected",
                },
            },
            "soc2": {
                "description": "SOC 2 (Service Organization Control)",
                "violations": {
                    "security.pii": "Data exposure (confidentiality control failure)",
                    "unauthorized_data_access": "Access control violation",
                    "behavior_drift": "Unexpected behavior (integrity control failure)",
                    "audit_log_tamper": "Audit trail compromise",
                },
            },
        }

    def generate_report(
        self,
        audit_records: list[dict[str, Any]],
        standards: list[str],
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> ComplianceReport:
        """
        Generate a compliance report from audit records.

        Args:
            audit_records: List of audit log entries
            standards: List of standards to audit against (gdpr, hipaa, soc2)
            start_time: Report start time
            end_time: Report end time

        Returns:
            ComplianceReport
        """
        now = datetime.now(timezone.utc)
        start_time = start_time or now.replace(day=1)
        end_time = end_time or now

        violations: list[ComplianceViolation] = []
        violations_by_severity: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        violations_by_standard: dict[str, int] = {s: 0 for s in standards}
        violations_by_agent: dict[str, int] = {}

        # Scan audit records for violations
        for record in audit_records:
            ts_str = record.get("timestamp", "")
            try:
                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                if not (start_time <= ts <= end_time):
                    continue
            except (ValueError, AttributeError):
                continue

            event_type = record.get("event_type", "")
            severity = record.get("severity", "info")
            agent_id = record.get("agent_id", "unknown")
            run_id = record.get("run_id", "")
            payload = record.get("payload", {})
            threat = payload.get("threat", "")

            # Check each standard
            for standard in standards:
                rules = self._rules.get(standard, {})
                violations_map = rules.get("violations", {})

                # Check if this threat/event matches a violation
                if event_type in violations_map or threat in violations_map:
                    violation_msg = violations_map.get(event_type) or violations_map.get(threat)
                    violation = ComplianceViolation(
                        violation_id=str(uuid4())[:8],
                        standard=standard,
                        severity=severity,
                        agent_id=agent_id,
                        run_id=run_id,
                        timestamp=ts_str,
                        description=violation_msg or f"{event_type}/{threat}",
                        remediation=self._get_remediation(standard, event_type, threat),
                        evidence=payload,
                    )
                    violations.append(violation)
                    violations_by_severity[severity] = violations_by_severity.get(severity, 0) + 1
                    violations_by_standard[standard] = violations_by_standard.get(standard, 0) + 1
                    violations_by_agent[agent_id] = violations_by_agent.get(agent_id, 0) + 1

        # Calculate risk score (0-100)
        critical_count = violations_by_severity.get("critical", 0)
        high_count = violations_by_severity.get("high", 0)
        medium_count = violations_by_severity.get("medium", 0)
        risk_score = min(100, critical_count * 25 + high_count * 10 + medium_count * 3)

        # Generate recommendation
        if risk_score > 80:
            recommendation = "IMMEDIATE ACTION REQUIRED: Critical compliance violations detected. Stop agent operations and investigate."
        elif risk_score > 50:
            recommendation = "HIGH RISK: Multiple compliance issues detected. Address high-severity violations within 24 hours."
        elif risk_score > 20:
            recommendation = "MEDIUM RISK: Some compliance violations detected. Schedule remediation within 7 days."
        else:
            recommendation = "LOW RISK: Minimal violations. Continue monitoring and maintain current controls."

        report = ComplianceReport(
            report_id=str(uuid4())[:12],
            generated_at=now.isoformat(),
            standards_audited=standards,
            organization=self._organization,
            reporting_period_start=start_time.isoformat(),
            reporting_period_end=end_time.isoformat(),
            total_violations=len(violations),
            violations_by_severity=violations_by_severity,
            violations_by_standard=violations_by_standard,
            violations_by_agent=violations_by_agent,
            violations=[asdict(v) for v in violations],
            risk_score=risk_score,
            recommendation=recommendation,
        )

        return report

    def _get_remediation(self, standard: str, event_type: str, threat: str) -> str:
        """Get recommended remediation for a violation."""
        remediations = {
            "security.pii": "Enable PII redaction, review agent permissions, implement data masking",
            "taint_exfiltration_block": "Audit taint tracking rules, verify agent data access policies",
            "unauthorized_data_access": "Review and enforce ACLs, implement role-based access control",
            "behavior_drift": "Review agent behavior changes, re-baseline model, restrict agent scope",
            "audit_log_tamper": "Verify audit log integrity, enable tamper-evidence hashing, backup logs",
        }
        return remediations.get(threat) or remediations.get(event_type) or "Review agent behavior and enforce stricter policies"

    def save_report(self, report: ComplianceReport, output_path: str) -> None:
        """Save report to file."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(report.to_json(), encoding="utf-8")
        logger.info("Compliance report saved to %s", output_path)

    def save_report_html(self, report: ComplianceReport, output_path: str) -> None:
        """Save report as HTML for easy viewing."""
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>AgentWall Compliance Report - {report.report_id}</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; margin: 40px; color: #333; }}
        .header {{ border-bottom: 3px solid #0d47a1; padding-bottom: 20px; }}
        .summary {{ background: #f5f5f5; padding: 20px; border-radius: 8px; margin: 20px 0; }}
        .risk-score {{ font-size: 48px; font-weight: bold; color: {'#d32f2f' if report.risk_score > 50 else '#f57c00' if report.risk_score > 20 else '#388e3c'}; }}
        table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }}
        th {{ background: #0d47a1; color: white; }}
        .violation {{ margin: 15px 0; padding: 15px; border-left: 4px solid #d32f2f; background: #fff3e0; }}
        .critical {{ border-left-color: #d32f2f; }}
        .high {{ border-left-color: #f57c00; }}
        .medium {{ border-left-color: #fbc02d; }}
        .low {{ border-left-color: #388e3c; }}
    </style>
</head>
<body>
    <div class=\"header\">
        <h1>AgentWall Compliance Report</h1>
        <p><strong>Report ID:</strong> {report.report_id}</p>
        <p><strong>Organization:</strong> {report.organization}</p>
        <p><strong>Generated:</strong> {report.generated_at}</p>
        <p><strong>Period:</strong> {report.reporting_period_start} to {report.reporting_period_end}</p>
    </div>

    <div class=\"summary\">
        <div style=\"display: grid; grid-template-columns: 1fr 1fr; gap: 20px;\">
            <div>
                <h3>Risk Score</h3>
                <div class=\"risk-score\">{report.risk_score:.0f}/100</div>
            </div>
            <div>
                <h3>Standards Audited</h3>
                <p>{', '.join(s.upper() for s in report.standards_audited)}</p>
            </div>
        </div>
        <h3 style=\"margin-top: 20px;\">Executive Summary</h3>
        <p><strong>{report.recommendation}</strong></p>
    </div>

    <h2>Violation Summary</h2>
    <p><strong>Total Violations:</strong> {report.total_violations}</p>
    <table>
        <tr>
            <th>Severity</th>
            <th>Count</th>
        </tr>
"""
        for sev, count in report.violations_by_severity.items():
            html += f"        <tr><td>{sev.capitalize()}</td><td>{count}</td></tr>\n"
        html += "    </table>\n"

        if report.violations:
            html += "    <h2>Detailed Violations</h2>\n"
            for v in report.violations[:50]:  # Show first 50
                html += f"""
    <div class=\"violation {v['severity']}\">
        <p><strong>Violation ID:</strong> {v['violation_id']}</p>
        <p><strong>Standard:</strong> {v['standard'].upper()}</p>
        <p><strong>Agent:</strong> {v['agent_id']}</p>
        <p><strong>Description:</strong> {v['description']}</p>
        <p><strong>Remediation:</strong> {v['remediation']}</p>
        <p><strong>Timestamp:</strong> {v['timestamp']}</p>
    </div>
"""
            if len(report.violations) > 50:
                html += f"    <p><em>... and {len(report.violations) - 50} more violations</em></p>\n"

        html += """
</body>
</html>
"""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(html, encoding="utf-8")
        logger.info("Compliance report HTML saved to %s", output_path)
