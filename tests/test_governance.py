"""Tests for governance module."""
import pytest
import tempfile
import os
from agentwall.governance.policy_engine import PolicyEngineInterceptor, load_policies
from agentwall.governance.acl import is_tool_allowed, get_tool_category
from agentwall.governance.compliance import ComplianceChecker, check_gdpr, check_hipaa
from agentwall.core.config import GovernanceConfig
from agentwall.core.context import RunContext
from agentwall.core.interceptor import InterceptorError
from agentwall.core.event_bus import reset_bus


@pytest.fixture(autouse=True)
def fresh_bus():
    reset_bus()
    yield
    reset_bus()


class TestPolicyEngine:
    @pytest.fixture
    def policy_file(self):
        content = 'version: "1"\npolicies:\n  - name: block_bash\n    match:\n      event_type: tool.call\n      tool_name: bash\n    action: deny\n    severity: critical\n  - name: limit_search\n    match:\n      event_type: tool.call\n      tool_name: web_search\n    action: count\n    limit: 2\n    severity: warning\n'
        # Write and close before yielding (Windows file locking fix)
        fd, path = tempfile.mkstemp(suffix=".yaml")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
            yield path
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass

    @pytest.mark.asyncio
    async def test_deny_policy_blocks_tool(self, policy_file):
        cfg = GovernanceConfig(policy_file=policy_file, enable_rate_limiting=False)
        engine = PolicyEngineInterceptor(cfg)
        ctx = RunContext()
        with pytest.raises(InterceptorError) as exc_info:
            await engine.before_tool("bash", {"cmd": "ls"}, ctx)
        assert "block_bash" in str(exc_info.value) or "denied" in str(exc_info.value).lower()

    @pytest.mark.asyncio
    async def test_rate_limit_policy_enforced(self, policy_file):
        cfg = GovernanceConfig(policy_file=policy_file, enable_rate_limiting=False)
        engine = PolicyEngineInterceptor(cfg)
        ctx = RunContext()
        # First 2 calls should pass
        await engine.before_tool("web_search", {"query": "test1"}, ctx)
        await engine.before_tool("web_search", {"query": "test2"}, ctx)
        # 3rd should be blocked
        with pytest.raises(InterceptorError):
            await engine.before_tool("web_search", {"query": "test3"}, ctx)

    @pytest.mark.asyncio
    async def test_unmatched_tool_passes(self, policy_file):
        cfg = GovernanceConfig(policy_file=policy_file, enable_rate_limiting=False)
        engine = PolicyEngineInterceptor(cfg)
        ctx = RunContext()
        result = await engine.before_tool("read_file", {"path": "data.txt"}, ctx)
        assert result is not None

    def test_load_policies(self, policy_file):
        policies = load_policies(policy_file)
        assert len(policies) == 2
        names = [p.name for p in policies]
        assert "block_bash" in names
        assert "limit_search" in names


class TestACL:
    def test_admin_can_use_shell(self):
        assert is_tool_allowed("bash", "admin") is True

    def test_standard_cannot_use_shell(self):
        assert is_tool_allowed("bash", "standard") is False

    def test_standard_can_use_web_search(self):
        assert is_tool_allowed("web_search", "standard") is True

    def test_restricted_cannot_use_database(self):
        assert is_tool_allowed("sql_query", "restricted") is False

    def test_unknown_tool_allowed_by_default(self):
        assert is_tool_allowed("my_custom_tool_xyz", "standard") is True

    def test_tool_categories(self):
        assert get_tool_category("bash") == "shell"
        assert get_tool_category("web_search") == "network"
        assert get_tool_category("sql_query") == "database"


class TestCompliance:
    def test_gdpr_email_flagged(self):
        hits = check_gdpr("User email: person@company.com")
        assert any("email" in h for h in hits)

    def test_hipaa_diagnosis_flagged(self):
        hits = check_hipaa("Patient diagnosis: hypertension")
        assert any("medical" in h for h in hits)

    def test_clean_text_no_flags(self):
        gdpr = check_gdpr("The weather is nice today.")
        hipaa = check_hipaa("Calculate the sum of these numbers.")
        assert len(gdpr) == 0
        assert len(hipaa) == 0

    @pytest.mark.asyncio
    async def test_compliance_checker_publishes_event(self):
        checker = ComplianceChecker(standards=["gdpr"])
        ctx = RunContext()
        # Should not raise, just publish event
        await checker.scan("Email: test@test.com", ctx, source="test")
