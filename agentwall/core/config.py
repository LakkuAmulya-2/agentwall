"""AgentWall configuration — all tunables in one place."""
from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field, is_dataclass
from pathlib import Path
from typing import Any


@dataclass
class SecurityConfig:
    enable_prompt_injection_detection: bool = True
    prompt_injection_threshold: float = 0.75
    # Optional ML-backed injection detector (DeBERTa-v3 by default). Off by
    # default so AgentWall installs with zero ML dependencies; enable with
    # ``pip install agentwall[ml]`` and ``enable_ml_prompt_injection=True``.
    enable_ml_prompt_injection: bool = False
    ml_prompt_injection_model: str = "protectai/deberta-v3-base-prompt-injection-v2"
    ml_prompt_injection_threshold: float = 0.85
    enable_pii_detection: bool = True
    pii_redact: bool = True
    enable_tool_validation: bool = True
    blocked_tools: list[str] = field(default_factory=list)
    allowed_tools: list[str] = field(default_factory=list)  # empty = all allowed
    enable_anomaly_detection: bool = True
    enable_taint_tracking: bool = True
    enable_mcp_guard: bool = True
    enable_a2a_guard: bool = False
    max_mcp_calls_per_minute: int = 60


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
    enable_kill_switch: bool = True


@dataclass
class ObservabilityConfig:
    enable_tracing: bool = True
    enable_metrics: bool = True
    enable_audit_log: bool = True
    enable_watermark: bool = True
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
    default_agent_permissions: list[str] = field(default_factory=list)
    enable_compliance_checks: bool = True
    enable_compliance_reports: bool = True
    compliance_standards: list[str] = field(default_factory=lambda: ["gdpr", "hipaa"])


@dataclass
class DashboardConfig:
    enabled: bool = True
    host: str = "127.0.0.1"
    port: int = 8765
    auth_token: str | None = None
    enable_policy_editor: bool = True
    enable_hitl_ui: bool = True
    enable_kill_switch: bool = True
    enable_hub: bool = True
    allow_policy_edit: bool = False  # must be explicitly enabled; off by default for safety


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
    behavior_drift_threshold: float = 0.7
    behavior_snapshots_dir: str = "./agentwall_snapshots"
    enable_explainability: bool = True
    enable_self_learning: bool = True
    enable_multi_agent: bool = True

    # Human-in-the-loop
    enable_hitl: bool = False                  # off by default (requires approval callback)
    hitl_high_risk_only: bool = True           # only HITL for high-risk operations
    enable_hitl_browser: bool = True           # use browser/web-based approvals when HITL is enabled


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
        if config_file := os.getenv("AGENTWALL_CONFIG_FILE"):
            try:
                cfg = cls.from_file(config_file)
            except Exception as exc:
                logger = logging.getLogger("agentwall.config")
                logger.warning("Could not load config file %s: %s", config_file, exc)
        cfg.environment = os.getenv("AGENTWALL_ENV", cfg.environment)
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
    def from_file(cls, path: str) -> "AgentWallConfig":
        config_path = Path(path)
        if not config_path.exists():
            raise FileNotFoundError(f"Config file not found: {path}")

        text = config_path.read_text(encoding="utf-8")
        suffix = config_path.suffix.lower()
        if suffix in (".yml", ".yaml"):
            import yaml
            data = yaml.safe_load(text) or {}
        elif suffix == ".json":
            data = json.loads(text)
        else:
            try:
                import yaml
                data = yaml.safe_load(text) or {}
            except Exception:
                data = json.loads(text)

        if not isinstance(data, dict):
            raise ValueError("Config file must contain a top-level mapping")
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AgentWallConfig":
        cfg = cls()

        def _apply(section: Any, values: dict[str, Any]) -> None:
            for key, value in values.items():
                if not hasattr(section, key):
                    continue
                current = getattr(section, key)
                if is_dataclass(current) and isinstance(value, dict):
                    _apply(current, value)
                else:
                    setattr(section, key, value)

        _apply(cfg, data)
        return cfg
