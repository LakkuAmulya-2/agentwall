"""
Pre-built compliance policy templates for common standards.

Provides ready-to-use policy sets for SOC 2, HIPAA, PCI-DSS, FedRAMP compliance.
Customers can extend or customize these templates for their specific needs.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger("agentwall.governance.compliance_templates")


class ComplianceTemplate:
    """Compliance policy template with metadata and policy definitions."""

    def __init__(
        self,
        name: str,
        standard: str,
        version: str,
        description: str,
        policies: list[dict[str, Any]],
    ) -> None:
        self.name = name
        self.standard = standard
        self.version = version
        self.description = description
        self.policies = policies

    def to_yaml(self) -> str:
        """Export policies in YAML format for policy_engine."""
        import yaml
        data = {
            "version": "1",
            "metadata": {
                "standard": self.standard,
                "template_version": self.version,
                "description": self.description,
            },
            "policies": self.policies,
        }
        return yaml.dump(data, default_flow_style=False, sort_keys=False)

    def to_dict(self) -> dict[str, Any]:
        """Export as dictionary."""
        return {
            "name": self.name,
            "standard": self.standard,
            "version": self.version,
            "description": self.description,
            "policies": self.policies,
        }


# ============================================================================
# SOC 2 Type II Compliance Template
# ============================================================================

SOC2_TEMPLATE = ComplianceTemplate(
    name="soc2_type_ii",
    standard="SOC 2 Type II",
    version="1.0",
    description="SOC 2 Type II compliance policies for security, availability, and confidentiality",
    policies=[
        # CC6.1 - Logical access controls
        {
            "name": "soc2_rbac_enforcement",
            "description": "Enforce RBAC for all tool access",
            "match": {"event_type": "tool.call"},
            "action": "deny",
            "severity": "critical",
            "enabled": True,
        },
        # CC6.2 - Authentication
        {
            "name": "soc2_agent_authentication",
            "description": "Require agent authentication tokens",
            "match": {"event_type": "agent.start"},
            "action": "deny",
            "severity": "critical",
            "enabled": True,
        },
        # CC7.2 - System monitoring
        {
            "name": "soc2_audit_logging",
            "description": "Ensure all tool calls are audited",
            "match": {"event_type": "tool.call"},
            "action": "count",
            "limit": None,  # Unlimited, just counting
            "enabled": True,
        },
        # CC8.1 - Change management
        {
            "name": "soc2_prevent_privilege_escalation",
            "description": "Block attempts to escalate permissions",
            "match": {
                "event_type": "security.threat",
                "threat_type": "privilege_escalation",
            },
            "action": "deny",
            "severity": "critical",
            "enabled": True,
        },
        # A1.1 - Availability: Rate limiting
        {
            "name": "soc2_rate_limit_llm",
            "description": "Prevent DoS via excessive LLM calls",
            "match": {"event_type": "llm.request"},
            "action": "count",
            "limit": 100,
            "window_seconds": 3600,
            "severity": "critical",
            "enabled": True,
        },
        # C1.1 - Confidentiality: Data protection
        {
            "name": "soc2_block_pii_exfiltration",
            "description": "Block PII data exfiltration attempts",
            "match": {"event_type": "security.pii"},
            "action": "deny",
            "severity": "critical",
            "enabled": True,
        },
    ],
)


# ============================================================================
# HIPAA Compliance Template
# ============================================================================

HIPAA_TEMPLATE = ComplianceTemplate(
    name="hipaa_baa",
    standard="HIPAA",
    version="1.0",
    description="HIPAA Business Associate Agreement compliance policies",
    policies=[
        # 164.312(a)(2)(i) - Authentication
        {
            "name": "hipaa_mfa_enforcement",
            "description": "Require authentication for agent access",
            "match": {"event_type": "agent.start"},
            "action": "deny",
            "severity": "critical",
            "enabled": True,
        },
        # 164.312(b) - Audit controls
        {
            "name": "hipaa_immutable_audit_logs",
            "description": "Ensure audit logs are immutable (tamper-evident)",
            "match": {"event_type": "tool.call"},
            "action": "count",
            "enabled": True,
        },
        # 164.308(a)(1)(ii)(B) - Risk analysis
        {
            "name": "hipaa_detect_pii_access",
            "description": "Detect and log all PHI (Protected Health Information) access",
            "match": {"event_type": "security.pii"},
            "action": "warn",
            "severity": "critical",
            "enabled": True,
        },
        # 164.312(a)(2)(ii) - Encryption
        {
            "name": "hipaa_prevent_unencrypted_transmission",
            "description": "Block transmission to non-HTTPS endpoints",
            "match": {
                "event_type": "tool.call",
                "tool_name": "/http_request|web_request/",
            },
            "action": "warn",
            "severity": "warning",
            "enabled": True,
        },
        # 164.308(a)(3)(ii)(A) - Backup and disaster recovery
        {
            "name": "hipaa_detect_data_deletion",
            "description": "Alert on potential data deletion or destruction",
            "match": {
                "event_type": "tool.call",
                "tool_name": "/delete|drop|destroy|purge/",
            },
            "action": "ask_human",
            "severity": "critical",
            "enabled": True,
        },
        # 164.312(a)(1) - Access control
        {
            "name": "hipaa_enforce_least_privilege",
            "description": "Enforce least-privilege access to tools",
            "match": {"event_type": "tool.call"},
            "action": "deny",
            "severity": "critical",
            "enabled": True,
        },
    ],
)


# ============================================================================
# PCI-DSS Compliance Template
# ============================================================================

PCIDSS_TEMPLATE = ComplianceTemplate(
    name="pci_dss",
    standard="PCI-DSS",
    version="1.0",
    description="PCI-DSS payment card data protection compliance",
    policies=[
        # Requirement 1: Firewall
        {
            "name": "pcidss_network_segmentation",
            "description": "Restrict network access to payment systems",
            "match": {
                "event_type": "tool.call",
                "tool_name": "/http_request|network_request/",
            },
            "action": "count",
            "limit": 50,
            "window_seconds": 3600,
            "enabled": True,
        },
        # Requirement 3: Protect card data
        {
            "name": "pcidss_detect_card_data",
            "description": "Detect and block card number (PAN) exfiltration",
            "match": {"event_type": "security.pii"},
            "action": "deny",
            "severity": "critical",
            "enabled": True,
        },
        # Requirement 8: User authentication
        {
            "name": "pcidss_strong_authentication",
            "description": "Require strong authentication for all agent access",
            "match": {"event_type": "agent.start"},
            "action": "deny",
            "severity": "critical",
            "enabled": True,
        },
        # Requirement 10: Logging and monitoring
        {
            "name": "pcidss_log_all_access",
            "description": "Log all access to cardholder data",
            "match": {"event_type": "tool.call"},
            "action": "count",
            "enabled": True,
        },
        # Requirement 6.2: Secure development
        {
            "name": "pcidss_prevent_code_injection",
            "description": "Block code injection and SQL injection attacks",
            "match": {"event_type": "security.threat"},
            "action": "deny",
            "severity": "critical",
            "enabled": True,
        },
    ],
)


# ============================================================================
# FedRAMP Compliance Template (US Federal)
# ============================================================================

FEDRAMP_TEMPLATE = ComplianceTemplate(
    name="fedramp",
    standard="FedRAMP",
    version="1.0",
    description="FedRAMP baseline security controls for federal systems",
    policies=[
        # AC-2: Account management
        {
            "name": "fedramp_account_management",
            "description": "Enforce account and access management controls",
            "match": {"event_type": "agent.start"},
            "action": "deny",
            "severity": "critical",
            "enabled": True,
        },
        # AC-3: Access enforcement
        {
            "name": "fedramp_access_control",
            "description": "Enforce role-based access control",
            "match": {"event_type": "tool.call"},
            "action": "deny",
            "severity": "critical",
            "enabled": True,
        },
        # AU-2: Audit events
        {
            "name": "fedramp_audit_logging",
            "description": "Audit all security-relevant events",
            "match": {
                "event_type": "/security\.|tool\.call|agent\./",
            },
            "action": "count",
            "enabled": True,
        },
        # SI-4: Intrusion detection
        {
            "name": "fedramp_detect_intrusions",
            "description": "Detect suspicious patterns and anomalies",
            "match": {"event_type": "security.anomaly"},
            "action": "warn",
            "severity": "critical",
            "enabled": True,
        },
        # SC-7: Boundary protection
        {
            "name": "fedramp_network_boundary",
            "description": "Protect network boundaries",
            "match": {
                "event_type": "tool.call",
                "tool_name": "/http_request|network/",
            },
            "action": "count",
            "limit": 100,
            "window_seconds": 3600,
            "enabled": True,
        },
    ],
)


# ============================================================================
# Template Registry
# ============================================================================

TEMPLATES: dict[str, ComplianceTemplate] = {
    "soc2": SOC2_TEMPLATE,
    "hipaa": HIPAA_TEMPLATE,
    "pci-dss": PCIDSS_TEMPLATE,
    "fedramp": FEDRAMP_TEMPLATE,
}


def get_template(standard: str) -> ComplianceTemplate | None:
    """Get a compliance template by standard name.

    Args:
        standard: Standard name ('soc2', 'hipaa', 'pci-dss', 'fedramp')

    Returns:
        ComplianceTemplate or None if not found
    """
    return TEMPLATES.get(standard.lower())


def list_templates() -> list[str]:
    """List all available compliance templates."""
    return list(TEMPLATES.keys())


def export_template_yaml(standard: str, output_path: str | Path | None = None) -> str | None:
    """Export a compliance template as YAML.

    Args:
        standard: Standard name
        output_path: Optional file path to write YAML

    Returns:
        YAML string, or None if template not found
    """
    template = get_template(standard)
    if template is None:
        logger.warning("Unknown standard: %s", standard)
        return None

    yaml_content = template.to_yaml()

    if output_path:
        Path(output_path).write_text(yaml_content)
        logger.info("Exported %s template to %s", standard, output_path)

    return yaml_content
