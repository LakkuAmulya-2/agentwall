"""AgentWall configuration — all tunables in one place."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any


@dataclass
class SecurityConfig:
    enable_prompt_injection_detection: bool = True
    prompt_injection_threshold: float = 0.75
    enable_pii_detection: bool = True
    pii_redact: bool = True
    enable_tool_validation: bool = True
    blocked_tools: list[str] = field(default_factory=list)
    allowed_tools: list[str] = field(default_factory=list)  # empty = all allowed
    enable_anomaly_detection: bool = True


@dataclass
class ReliabilityConfig:
    enable_loop_detection: bool = True
    max_iterations: int = 50
    loop_similarity_threshold: float = 0.95
    enable_timeout: bool = True
    step_timeout_seconds: float = 120.0
    total_timeout_seconds: float = 600.0
    enable_retry_guard: bool = True
    max_retries: int = 3
    enable_budget_guard: bool = True
    max_tokens_per_run: int = 100_000
    max_cost_usd: float = 5.0


@dataclass
class ObservabilityConfig:
    enable_tracing: bool = True
    enable_metrics: bool = True
    enable_audit_log: bool = True
    audit_log_path: str = "./agentwall_audit.jsonl"
    metrics_port: int = 9090
    otlp_endpoint: str | None = None
    log_level: str = "INFO"
    trace_pii: bool = False  # if False, PII is redacted in traces


@dataclass
class GovernanceConfig:
    policy_file: str | None = None
    enable_rate_limiting: bool = True
    rate_limit_rpm: int = 60
    enable_acl: bool = False
    default_agent_role: str = "standard"
    enable_compliance_checks: bool = True
    compliance_standards: list[str] = field(default_factory=lambda: ["gdpr", "hipaa"])


@dataclass
class DashboardConfig:
    enabled: bool = True
    host: str = "127.0.0.1"
    port: int = 8765
    auth_token: str | None = None


@dataclass
class SafetyConfig:
    """AI Safety layer — hallucination, content moderation, secrets, constitutional AI."""
    # Secret scanner
    enable_secret_scanner: bool = True
    secret_scanner_block: bool = True          # block if secrets found in output

    # Content moderation
    enable_content_moderation: bool = True
    content_mod_block: bool = False            # warn by default; set True to hard-block

    # Hallucination detection
    enable_hallucination_detection: bool = True
    hallucination_warn_threshold: float = 0.4  # 0-1; emit warning above this
    hallucination_block_threshold: float = 0.8 # 0-1; block above this

    # Constitutional AI
    enable_constitutional_guard: bool = True
    constitutional_principles: list[str] = field(
        default_factory=lambda: ["no_deception", "no_manipulation", "no_harm_facilitation",
                                  "privacy_respect", "disclose_ai_identity", "scope_compliance"]
    )

    # Output validation
    enable_output_validation: bool = False     # off by default (requires schema config)
    output_max_length: int = 50_000
    output_min_length: int = 1

    # Behavior drift
    enable_behavior_drift: bool = True
    behavior_drift_threshold: float = 0.4      # 0-1 drift score to emit warning
    behavior_snapshots_dir: str = ".agentwall_snapshots"

    # Human-in-the-loop
    enable_hitl: bool = False                  # off by default (requires approval callback)
    hitl_high_risk_only: bool = True           # only HITL for high-risk operations


@dataclass
class TrustConfig:
    """Zero-Trust and agent trust scoring configuration."""
    enable_zero_trust: bool = True
    require_agent_id: bool = True
    require_valid_role: bool = True
    minimum_trust_level: str = "untrusted"    # untrusted | verified | trusted | privileged

    enable_trust_scoring: bool = True
    trust_scores_file: str = "agentwall_trust.json"

    enable_attestation: bool = True           # issue compliance certificates per run


@dataclass
class AgentWallConfig:
    security: SecurityConfig = field(default_factory=SecurityConfig)
    reliability: ReliabilityConfig = field(default_factory=ReliabilityConfig)
    observability: ObservabilityConfig = field(default_factory=ObservabilityConfig)
    governance: GovernanceConfig = field(default_factory=GovernanceConfig)
    safety: SafetyConfig = field(default_factory=SafetyConfig)
    trust: TrustConfig = field(default_factory=TrustConfig)
    dashboard: DashboardConfig = field(default_factory=DashboardConfig)
    agent_id: str | None = None
    environment: str = "production"
    tags: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_env(cls) -> "AgentWallConfig":
        cfg = cls()
        cfg.environment = os.getenv("AGENTWALL_ENV", "production")
        if token := os.getenv("AGENTWALL_DASHBOARD_TOKEN"):
            cfg.dashboard.auth_token = token
        if log_path := os.getenv("AGENTWALL_AUDIT_LOG"):
            cfg.observability.audit_log_path = log_path
        if max_tokens := os.getenv("AGENTWALL_MAX_TOKENS"):
            cfg.reliability.max_tokens_per_run = int(max_tokens)
        if max_cost := os.getenv("AGENTWALL_MAX_COST_USD"):
            cfg.reliability.max_cost_usd = float(max_cost)
        if hitl_enabled := os.getenv("AGENTWALL_HITL"):
            cfg.safety.enable_hitl = hitl_enabled.lower() in ("1", "true", "yes")
        if zt_disabled := os.getenv("AGENTWALL_DISABLE_ZERO_TRUST"):
            cfg.trust.enable_zero_trust = zt_disabled.lower() not in ("1", "true", "yes")
        return cfg

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AgentWallConfig":
        cfg = cls()
        for section_name, section_data in data.items():
            if hasattr(cfg, section_name) and isinstance(section_data, dict):
                section = getattr(cfg, section_name)
                for k, v in section_data.items():
                    if hasattr(section, k):
                        setattr(section, k, v)
        return cfg
