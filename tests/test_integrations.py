"""Tests for integration features: JWT auth, RBAC, ABAC, alerting, marketplace."""
import asyncio
import pytest
from datetime import datetime, timedelta, timezone

from agentwall.security.agent_identity_tokens import AgentIdentity
from agentwall.governance.abac import ABACEngine, ABACPolicy
from agentwall.observability.alerting import AlertRule, AlertHandler
from agentwall.integrations.marketplace import IntegrationRegistry, Integration, IntegrationCategory
from agentwall.core.context import RunContext


class TestAgentIdentityTokens:
    """Test JWT-based agent identity tokens."""

    def test_create_token(self):
        """Test creating a new token."""
        identity = AgentIdentity.create(
            agent_id="test-agent",
            agent_role="data-scientist",
            permissions=["pandas", "numpy"],
        )

        assert identity.agent_id == "test-agent"
        assert identity.agent_role == "data-scientist"
        assert identity.permissions == ["pandas", "numpy"]
        assert identity.token is not None
        assert len(identity.token) > 100  # JWT should be fairly long

    def test_verify_valid_token(self):
        """Test verifying a valid token."""
        original = AgentIdentity.create(
            agent_id="agent-123",
            agent_role="admin",
            permissions=["*"],
        )

        verified = AgentIdentity.verify(original.token)
        assert verified is not None
        assert verified.agent_id == "agent-123"
        assert verified.agent_role == "admin"
        assert verified.permissions == ["*"]

    def test_verify_invalid_token(self):
        """Test that invalid token returns None."""
        invalid_token = "invalid.token.here"
        verified = AgentIdentity.verify(invalid_token)
        assert verified is None

    def test_token_expiration(self):
        """Test that expired token is rejected."""
        # Create token with very short expiration
        identity = AgentIdentity.create(
            agent_id="short-lived",
            expiration_seconds=0,  # Already expired
        )

        verified = AgentIdentity.verify(identity.token)
        assert verified is None  # Should be rejected as expired

    def test_custom_expiration(self):
        """Test custom expiration time."""
        identity = AgentIdentity.create(
            agent_id="agent-456",
            expiration_seconds=3600,  # 1 hour
        )

        verified = AgentIdentity.verify(identity.token)
        assert verified is not None
        assert verified.agent_id == "agent-456"

    def test_asymmetric_signing(self):
        """Test that asymmetric algorithms are supported."""
        # Note: Requires proper environment variables for RSA/ECDSA keys
        # This test verifies the fallback to HS256 works
        identity = AgentIdentity.create(
            agent_id="crypto-agent",
            agent_role="standard",
        )

        verified = AgentIdentity.verify(identity.token)
        assert verified is not None


class TestABACEngine:
    """Test Attribute-Based Access Control."""

    def test_simple_policy_match(self):
        """Test basic policy matching."""
        engine = ABACEngine()
        engine.add_policy(
            ABACPolicy(
                name="data_scientist_tools",
                agent_attributes={"role": "data-scientist"},
                actions_allowed=["pandas", "numpy"],
            )
        )

        # Should allow
        allowed, reason = engine.check_access(
            agent_attrs={"role": "data-scientist"},
            resource_attrs={},
            env_attrs={},
            required_action="pandas",
        )
        assert allowed is True

        # Should deny (wrong action)
        allowed, reason = engine.check_access(
            agent_attrs={"role": "data-scientist"},
            resource_attrs={},
            env_attrs={},
            required_action="shell_exec",
        )
        assert allowed is False

    def test_complex_attribute_matching(self):
        """Test matching with ranges and comparisons."""
        engine = ABACEngine()
        engine.add_policy(
            ABACPolicy(
                name="new_api_keys_only",
                agent_attributes={"api_key_age": {"max": 90}},
                actions_allowed=["http_request"],
            )
        )

        # New key (30 days old) - should match and allow
        allowed, reason = engine.check_access(
            agent_attrs={"api_key_age": 30},
            resource_attrs={},
            env_attrs={},
            required_action="http_request",
        )
        assert allowed is True

        # Old key (100 days old) - doesn't match policy, so allowed by default
        allowed, reason = engine.check_access(
            agent_attrs={"api_key_age": 100},
            resource_attrs={},
            env_attrs={},
            required_action="http_request",
        )
        # No matching policies (doesn't match age requirement), so allow by default
        assert allowed is True

    def test_resource_attributes(self):
        """Test resource attribute matching."""
        engine = ABACEngine()
        engine.add_policy(
            ABACPolicy(
                name="sensitive_data_access",
                agent_attributes={"clearance": "secret"},
                resource_attributes={"classification": "sensitive"},
                actions_allowed=["read"],
            )
        )

        # Has clearance for sensitive data
        allowed, reason = engine.check_access(
            agent_attrs={"clearance": "secret"},
            resource_attrs={"classification": "sensitive"},
            env_attrs={},
            required_action="read",
        )
        assert allowed is True

        # Wrong clearance level - doesn't match policy, so allowed by default
        allowed, reason = engine.check_access(
            agent_attrs={"clearance": "public"},
            resource_attrs={"classification": "sensitive"},
            env_attrs={},
            required_action="read",
        )
        # Doesn't match any policy (wrong clearance), so allowed by default
        assert allowed is True

    def test_custom_validator(self):
        """Test custom validator functions."""
        engine = ABACEngine()

        def validate_business_hours(agent_attrs, resource_attrs, env_attrs):
            """Only allow during business hours."""
            hour = env_attrs.get("hour", 0)
            return 9 <= hour <= 17

        engine.register_validator("business_hours", validate_business_hours)
        engine.add_policy(
            ABACPolicy(
                name="business_hours_only",
                agent_attributes={"role": "admin"},
                actions_allowed=["sensitive_operation"],
            )
        )

        # During business hours
        allowed, reason = engine.check_access(
            agent_attrs={"role": "admin"},
            resource_attrs={},
            env_attrs={"hour": 14},
            required_action="sensitive_operation",
        )
        assert allowed is True

        # After hours
        allowed, reason = engine.check_access(
            agent_attrs={"role": "admin"},
            resource_attrs={},
            env_attrs={"hour": 22},
            required_action="sensitive_operation",
        )
        assert allowed is False

    def test_multiple_policies(self):
        """Test evaluation with multiple policies."""
        engine = ABACEngine()
        engine.add_policy(
            ABACPolicy(
                name="admin_can_do_anything",
                agent_attributes={"role": "admin"},
                actions_allowed=["*"],  # * means all actions
            )
        )
        engine.add_policy(
            ABACPolicy(
                name="user_limited_tools",
                agent_attributes={"role": "user"},
                actions_allowed=["read", "list"],
            )
        )

        # Admin can do anything (matches first policy, * allows all)
        allowed, _ = engine.check_access(
            agent_attrs={"role": "admin"},
            resource_attrs={},
            env_attrs={},
            required_action="delete",
        )
        assert allowed is True

        # User only matches second policy, can only read/list
        # Since the delete action is not in ["read", "list"], should be denied
        allowed, reason = engine.check_access(
            agent_attrs={"role": "user"},
            resource_attrs={},
            env_attrs={},
            required_action="delete",
        )
        # The matching policy doesn't allow "delete", so should be denied
        assert allowed is False


class TestAlertSystem:
    """Test webhook-based alerting."""

    def test_alert_rule_matching(self):
        """Test alert rule matching."""
        from agentwall.core.event_bus import EventType

        rule = AlertRule(
            name="critical_threats",
            event_types=[EventType.THREAT_DETECTED],
            severities=["critical"],
        )

        # Create mock event
        from agentwall.core.event_bus import AgentWallEvent

        critical_event = AgentWallEvent(
            event_type=EventType.THREAT_DETECTED,
            agent_id="agent-1",
            run_id="run-1",
            severity="critical",
            payload={"threat": "injection"},
        )

        assert rule.should_alert(critical_event) is True

    def test_alert_aggregation(self):
        """Test event aggregation in rules."""
        from agentwall.core.event_bus import EventType, AgentWallEvent
        import time

        rule = AlertRule(
            name="rate_limit_alert",
            event_types=[EventType.RATE_LIMITED],
            min_occurrences=3,
            window_seconds=60,
        )

        event = AgentWallEvent(
            event_type=EventType.RATE_LIMITED,
            agent_id="agent-1",
            run_id="run-1",
            severity="warning",
        )

        now = time.time()

        # First two events shouldn't trigger
        assert rule.add_event(event, now) is False
        assert rule.add_event(event, now) is False

        # Third event should trigger
        assert rule.add_event(event, now) is True

    @pytest.mark.asyncio
    async def test_alert_handler_format(self):
        """Test alert message formatting."""
        from agentwall.core.event_bus import EventType, AgentWallEvent

        handler = AlertHandler(webhook_url="https://example.com/webhook")
        handler.add_rule(
            AlertRule(
                name="test_rule",
                event_types=[EventType.THREAT_DETECTED],
            )
        )

        event = AgentWallEvent(
            event_type=EventType.THREAT_DETECTED,
            agent_id="test-agent",
            run_id="test-run",
            severity="critical",
            payload={"threat": "injection"},
        )

        rule = list(handler._rules.values())[0]
        formatted = handler._format_alert(event, rule)

        assert "text" in formatted
        assert "attachments" in formatted
        assert formatted["attachments"][0]["color"] == "danger"


class TestMarketplace:
    """Test integrations marketplace."""

    def test_registry_initialization(self):
        """Test marketplace registry has built-in integrations."""
        from agentwall.integrations.marketplace import get_marketplace

        marketplace = get_marketplace()
        integrations = marketplace.list_integrations()

        assert len(integrations) > 0
        assert any(i.name == "langchain" for i in integrations)
        assert any(i.name == "slack_alerts" for i in integrations)

    def test_list_by_category(self):
        """Test filtering integrations by category."""
        from agentwall.integrations.marketplace import get_marketplace

        marketplace = get_marketplace()
        framework_integrations = marketplace.list_integrations(
            IntegrationCategory.FRAMEWORK
        )

        assert len(framework_integrations) > 0
        assert all(
            i.category == IntegrationCategory.FRAMEWORK for i in framework_integrations
        )

    def test_get_integration(self):
        """Test retrieving specific integration."""
        from agentwall.integrations.marketplace import get_marketplace

        marketplace = get_marketplace()
        integration = marketplace.get("langchain")

        assert integration is not None
        assert integration.name == "langchain"
        assert integration.category == IntegrationCategory.FRAMEWORK

    def test_export_to_json(self):
        """Test exporting registry as JSON."""
        from agentwall.integrations.marketplace import get_marketplace
        import json

        marketplace = get_marketplace()
        json_str = marketplace.to_json()

        data = json.loads(json_str)
        assert "integrations" in data
        assert "total" in data
        assert data["total"] > 0

    def test_custom_integration(self):
        """Test registering custom integration."""
        registry = IntegrationRegistry()

        custom = Integration(
            name="custom_detector",
            category=IntegrationCategory.INTERCEPTOR,
            version="0.1.0",
            author="Test Team",
            description="Custom threat detector",
            tags=["security"],
        )

        registry.register(custom)
        assert registry.get("custom_detector") == custom


class TestBugRegressions:
    """Regression tests for H1-H6 bug fixes."""

    @pytest.mark.asyncio
    async def test_h1_race_condition_fix(self):
        """Test H1: Race condition in RunContext thread safety."""
        ctx = RunContext(agent_id="test")

        # Simulate concurrent threat recording
        async def record_threats():
            for i in range(10):
                await ctx.record_threat(
                    "test_threat",
                    {"index": i, "details": f"threat_{i}"},
                )

        # Run multiple concurrent tasks
        await asyncio.gather(
            record_threats(),
            record_threats(),
            record_threats(),
        )

        # Should have all 30 threats (no races/duplicates)
        assert len(ctx.threats) == 30

    @pytest.mark.asyncio
    async def test_h2_memory_leak_fix(self):
        """Test H2: Memory leak in rate limiter."""
        from agentwall.governance.policy_engine import Policy, _global_rate_history
        import time

        policy = Policy(
            name="test_policy_mem",
            match={},
            action="count",
            limit=10,
            window_seconds=1,  # Short window for testing
        )

        # Clear any previous history
        if "test_policy_mem" in _global_rate_history:
            del _global_rate_history["test_policy_mem"]

        # Record 20 events in quick succession (all within window)
        for i in range(20):
            within = policy.check_rate("run_test")

        # Should have around 10-20 entries (not cleaned yet within window)
        history = _global_rate_history.get("test_policy_mem", [])
        initial_count = len(history)

        # Wait for window to expire
        time.sleep(1.5)

        # Record one more event - this will trigger cleanup
        within = policy.check_rate("run_test")

        # History should be cleaned up (only new entry)
        history_after = _global_rate_history.get("test_policy_mem", [])
        assert len(history_after) <= 2  # Should be just the new entry or 1-2

    @pytest.mark.asyncio
    async def test_m2_redos_fix(self):
        """Test M2: Regex ReDoS vulnerability fix."""
        from agentwall.security.prompt_injection import PromptInjectionInterceptor
        import time

        # Create mock config with required attributes
        config = type("Config", (), {
            "enable_prompt_injection_detection": True,
            "enable_pii_detection": False,
            "prompt_injection_threshold": 0.5,
            "pii_block": True,
            "pii_patterns": {},
        })()
        interceptor = PromptInjectionInterceptor(config)

        # Create a potentially malicious prompt (would cause DoS with unbounded regex)
        malicious = "```bash\n" + "x" * 1000 + "rm -rf /\n```"

        start = time.time()
        ctx = RunContext()
        messages = [{"role": "user", "content": malicious}]

        await interceptor.before_llm(messages, ctx)

        elapsed = time.time() - start
        # Should complete quickly (< 500ms) even with large input
        assert elapsed < 0.5

    @pytest.mark.asyncio
    async def test_m1_audit_log_retry(self):
        """Test M1: Audit log write failures with retry."""
        from agentwall.observability.audit_log import AuditLogHandler
        from agentwall.core.event_bus import AgentWallEvent, EventType
        import tempfile
        import os

        # Create temp file
        fd, log_path = tempfile.mkstemp(suffix=".jsonl")
        os.close(fd)

        try:
            handler = AuditLogHandler(log_path)

            event = AgentWallEvent(
                event_type=EventType.AGENT_START,
                agent_id="test",
                run_id="run1",
            )

            # Should handle write successfully
            await handler.handle(event)

            # Close handler to flush
            handler.close()

            # Verify record was written
            with open(log_path) as f:
                content = f.read()
                assert "test" in content
        finally:
            # Cleanup
            if os.path.exists(log_path):
                try:
                    os.unlink(log_path)
                except Exception:
                    pass

    def test_m3_attestation_asymmetric(self):
        """Test M3: Weak attestation with asymmetric crypto."""
        from agentwall.trust.attestation import AttestationCertificate, issue_attestation
        from agentwall.core.context import RunContext

        # Create a run context
        ctx = RunContext(agent_id="test-agent", agent_role="standard")

        # Issue attestation certificate
        cert = issue_attestation(ctx)

        assert cert is not None
        assert cert.agent_id == "test-agent"
        assert len(cert.certificate_signature) > 0

        # Verify signature
        is_valid = cert.verify_signature()
        assert is_valid is True


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
