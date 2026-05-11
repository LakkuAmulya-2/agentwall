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
class AgentWallConfig:
    security: SecurityConfig = field(default_factory=SecurityConfig)
    reliability: ReliabilityConfig = field(default_factory=ReliabilityConfig)
    observability: ObservabilityConfig = field(default_factory=ObservabilityConfig)
    governance: GovernanceConfig = field(default_factory=GovernanceConfig)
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
