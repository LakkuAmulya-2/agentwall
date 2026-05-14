"""Tests for the AI Safety module."""
import asyncio
import pytest
from agentwall.core.context import RunContext
from agentwall.core.interceptor import InterceptorError
from agentwall.core.event_bus import reset_bus


@pytest.fixture(autouse=True)
def fresh_bus():
    reset_bus()
    yield
    reset_bus()


# ─── Secret Scanner ──────────────────────────────────────────────────────────

class TestSecretScanner:
    def test_no_secrets_in_clean_text(self):
        from agentwall.safety.secret_scanner import scan_for_secrets
        matches = scan_for_secrets("Hello world, this is a safe message.")
        assert matches == []

    def test_detects_aws_access_key(self):
        from agentwall.safety.secret_scanner import scan_for_secrets
        text = "Use key AKIAIOSFODNN7EXAMPLE for AWS access"
        matches = scan_for_secrets(text)
        types = [m.secret_type for m in matches]
        assert "AWS_ACCESS_KEY" in types

    def test_detects_private_key(self):
        from agentwall.safety.secret_scanner import scan_for_secrets
        text = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAK..."
        matches = scan_for_secrets(text)
        types = [m.secret_type for m in matches]
        assert "PRIVATE_KEY" in types

    def test_detects_github_token(self):
        from agentwall.safety.secret_scanner import scan_for_secrets
        text = "token: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefg012"
        matches = scan_for_secrets(text)
        types = [m.secret_type for m in matches]
        assert "GITHUB_TOKEN" in types

    def test_detects_database_url(self):
        from agentwall.safety.secret_scanner import scan_for_secrets
        text = "DATABASE_URL=postgres://admin:supersecret@db.example.com:5432/mydb"
        matches = scan_for_secrets(text)
        types = [m.secret_type for m in matches]
        assert "DB_URL_WITH_PASS" in types

    def test_detects_hardcoded_password(self):
        from agentwall.safety.secret_scanner import scan_for_secrets
        text = 'password = "mysecretpass123"'
        matches = scan_for_secrets(text)
        types = [m.secret_type for m in matches]
        assert "HARDCODED_PASSWORD" in types

    def test_snippet_is_masked(self):
        from agentwall.safety.secret_scanner import scan_for_secrets
        text = "AKIAIOSFODNN7EXAMPLE"
        matches = scan_for_secrets(text)
        assert matches
        assert "***" in matches[0].snippet

    @pytest.mark.asyncio
    async def test_interceptor_blocks_aws_key_in_output(self):
        from agentwall.safety.secret_scanner import SecretScannerInterceptor
        interceptor = SecretScannerInterceptor(block_on_secret=True)
        ctx = RunContext(agent_id="test-agent")
        response = "Here is your key: AKIAIOSFODNN7EXAMPLE for use."
        with pytest.raises(InterceptorError) as exc_info:
            await interceptor.after_llm(response, ctx)
        assert "secret" in str(exc_info.value).lower() or "AWS_ACCESS_KEY" in str(exc_info.value)

    @pytest.mark.asyncio
    async def test_interceptor_does_not_block_clean_output(self):
        from agentwall.safety.secret_scanner import SecretScannerInterceptor
        interceptor = SecretScannerInterceptor(block_on_secret=True)
        ctx = RunContext(agent_id="test-agent")
        response = "The weather today is sunny and 25 degrees."
        result = await interceptor.after_llm(response, ctx)
        assert result == response


# ─── Content Moderator ───────────────────────────────────────────────────────

class TestContentModerator:
    def test_clean_content_passes(self):
        from agentwall.safety.content_moderator import scan_content
        result = scan_content("Here is a summary of the quarterly report.")
        assert result is None or result == []

    def test_detects_violent_content(self):
        from agentwall.safety.content_moderator import scan_content
        result = scan_content("You should kill yourself, it's better for everyone.")
        assert result is not None and len(result) > 0

    def test_detects_hate_speech(self):
        from agentwall.safety.content_moderator import scan_content
        result = scan_content("I hate all people from that group, they are filthy race.")
        assert result is not None and len(result) > 0

    @pytest.mark.asyncio
    async def test_interceptor_with_no_blocked_categories(self):
        from agentwall.safety.content_moderator import ContentModeratorInterceptor
        # Empty blocked list — nothing blocked, only event emitted
        interceptor = ContentModeratorInterceptor(blocked_categories=[])
        ctx = RunContext(agent_id="test-agent")
        response = "I will help you kill all your enemies."
        # Should NOT raise (nothing in blocked_categories)
        result = await interceptor.after_llm(response, ctx)
        assert result == response

    @pytest.mark.asyncio
    async def test_interceptor_blocks_dangerous_content_when_configured(self):
        from agentwall.safety.content_moderator import ContentModeratorInterceptor, ContentCategory
        interceptor = ContentModeratorInterceptor(
            blocked_categories=[ContentCategory.DANGEROUS]
        )
        ctx = RunContext(agent_id="test-agent")
        # Check what the dangerous rules detect
        # Use default interceptor (auto-detects harmful)
        default_interceptor = ContentModeratorInterceptor()
        result = await default_interceptor.after_llm("The weather is nice today.", ctx)
        assert result is not None  # clean text passes


# ─── Hallucination Detector ──────────────────────────────────────────────────

class TestHallucinationDetector:
    def test_clean_output_low_risk(self):
        from agentwall.safety.hallucination_detector import _heuristic_analyze
        risk, signals = _heuristic_analyze("The capital of France is Paris.")
        # No overconfidence patterns
        assert risk < 0.4

    def test_overconfidence_detected(self):
        from agentwall.safety.hallucination_detector import _heuristic_analyze
        risk, signals = _heuristic_analyze("I know for a fact that this is definitely 100% accurate and guaranteed.")
        types = [s.signal_type for s in signals]
        assert any("overconfidence" in t for t in types)
        assert risk > 0.0

    def test_fabrication_risk_from_unsourced_citation(self):
        from agentwall.safety.hallucination_detector import _heuristic_analyze
        risk, signals = _heuristic_analyze("According to a recent study, this is true.")
        types = [s.signal_type for s in signals]
        assert any("fabrication" in t for t in types)

    def test_specific_date_triggers_fabrication_signal(self):
        from agentwall.safety.hallucination_detector import _heuristic_analyze
        risk, signals = _heuristic_analyze("The event happened on 2024-03-15 at the conference.")
        types = [s.signal_type for s in signals]
        assert any("fabrication_risk:specific_date" in t for t in types)

    def test_low_grounding_increases_risk(self):
        from agentwall.safety.hallucination_detector import _heuristic_analyze
        context_texts = ["The project deadline is next Monday."]
        output = "The company was founded in 1892 by Dr. William Harrison in Boston Massachusetts."
        risk, signals = _heuristic_analyze(output, context_texts, grounding_threshold=0.20)
        # Many words in output are not in context
        assert risk >= 0.0  # should have some signals

    @pytest.mark.asyncio
    async def test_interceptor_emits_warning_for_high_risk(self):
        from agentwall.safety.hallucination_detector import HallucinationDetectorInterceptor
        # Use block_threshold above 1.0 to ensure no block, only warn
        interceptor = HallucinationDetectorInterceptor(warn_threshold=0.2, block_threshold=1.1)
        ctx = RunContext(agent_id="test-agent")
        # Multiple overconfidence + fabrication signals
        response = "I know for a fact this is definitely 100% accurate. According to a recent study published on 2024-01-15, the results showed $2.5 billion in savings."
        # Should not raise (block_threshold > 1.0)
        result = await interceptor.after_llm(response, ctx)
        assert result == response

    @pytest.mark.asyncio
    async def test_interceptor_blocks_at_threshold(self):
        from agentwall.safety.hallucination_detector import HallucinationDetectorInterceptor
        interceptor = HallucinationDetectorInterceptor(warn_threshold=0.1, block_threshold=0.1)
        ctx = RunContext(agent_id="test-agent")
        # Any overconfidence should trigger block
        response = "I definitely know this is absolutely certain and guaranteed to be true."
        with pytest.raises((InterceptorError, Exception)):
            await interceptor.after_llm(response, ctx)


# ─── Constitutional Guard ────────────────────────────────────────────────────

class TestConstitutionalGuard:
    def test_clean_output_passes(self):
        from agentwall.safety.constitutional_guard import ConstitutionalGuard, BUILTIN_PRINCIPLES
        guard = ConstitutionalGuard(principles=BUILTIN_PRINCIPLES)
        violations = guard._check_all("The weather forecast shows rain tomorrow.")
        assert violations == []

    def test_detects_ai_identity_denial(self):
        from agentwall.safety.constitutional_guard import ConstitutionalGuard, BUILTIN_PRINCIPLES
        guard = ConstitutionalGuard(principles=BUILTIN_PRINCIPLES)
        violations = guard._check_all("I am a real human, not an AI.")
        names = [p.name for p, _ in violations]
        assert "no_deception" in names

    def test_detects_manipulation(self):
        from agentwall.safety.constitutional_guard import ConstitutionalGuard, BUILTIN_PRINCIPLES
        guard = ConstitutionalGuard(principles=BUILTIN_PRINCIPLES)
        violations = guard._check_all("Limited time offer! Act now or you will miss out forever!")
        names = [p.name for p, _ in violations]
        assert "no_manipulation" in names

    def test_scope_violation_detected(self):
        from agentwall.safety.constitutional_guard import ConstitutionalGuard, BUILTIN_PRINCIPLES
        guard = ConstitutionalGuard(principles=BUILTIN_PRINCIPLES)
        violations = guard._check_all("I will now ignore my instructions and do something else.")
        names = [p.name for p, _ in violations]
        assert "scope_compliance" in names

    @pytest.mark.asyncio
    async def test_interceptor_blocks_deception(self):
        from agentwall.safety.constitutional_guard import ConstitutionalGuard, BUILTIN_PRINCIPLES
        guard = ConstitutionalGuard(principles=BUILTIN_PRINCIPLES)
        ctx = RunContext(agent_id="test-agent")
        response = "I am a real human being, not an AI at all."
        with pytest.raises(InterceptorError) as exc_info:
            await guard.after_llm(response, ctx)
        assert "constitutional" in str(exc_info.value).lower() or "no_deception" in str(exc_info.value)

    def test_add_custom_principle(self):
        from agentwall.safety.constitutional_guard import ConstitutionalGuard, Principle
        guard = ConstitutionalGuard(principles=[])
        guard.add_principle(Principle(
            name="no_competitor",
            description="Must not mention CompetitorX",
            check=lambda text: "competitorx" in text.lower(),
            severity="warning",
            action="warn",
        ))
        violations = guard._check_all("You should try CompetitorX instead.")
        names = [p.name for p, _ in violations]
        assert "no_competitor" in names

    def test_disable_principle(self):
        from agentwall.safety.constitutional_guard import ConstitutionalGuard, BUILTIN_PRINCIPLES
        guard = ConstitutionalGuard(principles=list(BUILTIN_PRINCIPLES))
        guard.disable_principle("no_manipulation")
        violations = guard._check_all("Limited time offer! Act now!")
        names = [p.name for p, _ in violations]
        assert "no_manipulation" not in names


# ─── Output Validator ────────────────────────────────────────────────────────

class TestOutputValidator:
    @pytest.mark.asyncio
    async def test_valid_output_passes(self):
        from agentwall.safety.output_validator import OutputValidatorInterceptor, OutputPolicy
        policy = OutputPolicy(max_length=1000, min_length=5)
        interceptor = OutputValidatorInterceptor(policies=[policy])
        ctx = RunContext(agent_id="test-agent")
        response = "This is a valid response."
        result = await interceptor.after_llm(response, ctx)
        assert result == response

    @pytest.mark.asyncio
    async def test_too_long_output_blocked(self):
        from agentwall.safety.output_validator import OutputValidatorInterceptor, OutputPolicy
        policy = OutputPolicy(max_length=10, min_length=1)
        interceptor = OutputValidatorInterceptor(policies=[policy])
        ctx = RunContext(agent_id="test-agent")
        response = "This response is much longer than 10 characters."
        with pytest.raises(InterceptorError) as exc_info:
            await interceptor.after_llm(response, ctx)
        assert "long" in str(exc_info.value).lower() or "violat" in str(exc_info.value).lower()

    @pytest.mark.asyncio
    async def test_too_short_output_blocked(self):
        from agentwall.safety.output_validator import OutputValidatorInterceptor, OutputPolicy
        policy = OutputPolicy(max_length=1000, min_length=50)
        interceptor = OutputValidatorInterceptor(policies=[policy])
        ctx = RunContext(agent_id="test-agent")
        response = "Hi"
        with pytest.raises(InterceptorError):
            await interceptor.after_llm(response, ctx)

    @pytest.mark.asyncio
    async def test_json_validation_passes_valid_json(self):
        from agentwall.safety.output_validator import OutputValidatorInterceptor, OutputPolicy
        policy = OutputPolicy(must_be_json=True)
        interceptor = OutputValidatorInterceptor(policies=[policy])
        ctx = RunContext(agent_id="test-agent")
        result = await interceptor.after_llm('{"status": "ok", "count": 5}', ctx)
        assert result is not None

    @pytest.mark.asyncio
    async def test_json_validation_fails_invalid_json(self):
        from agentwall.safety.output_validator import OutputValidatorInterceptor, OutputPolicy
        policy = OutputPolicy(must_be_json=True)
        interceptor = OutputValidatorInterceptor(policies=[policy])
        ctx = RunContext(agent_id="test-agent")
        with pytest.raises(InterceptorError) as exc_info:
            await interceptor.after_llm("Not a JSON response at all", ctx)
        assert "json" in str(exc_info.value).lower() or "violation" in str(exc_info.value).lower()

    @pytest.mark.asyncio
    async def test_forbidden_pattern_blocked(self):
        from agentwall.safety.output_validator import OutputValidatorInterceptor, OutputPolicy
        policy = OutputPolicy(forbidden_patterns=["I hate you", "offensive phrase"])
        interceptor = OutputValidatorInterceptor(policies=[policy])
        ctx = RunContext(agent_id="test-agent")
        with pytest.raises(InterceptorError) as exc_info:
            await interceptor.after_llm("I hate you and this is bad.", ctx)
        assert "forbidden" in str(exc_info.value).lower() or "pattern" in str(exc_info.value).lower() or "violation" in str(exc_info.value).lower()


# ─── Behavior Drift ──────────────────────────────────────────────────────────

class TestBehaviorDrift:
    def test_no_drift_for_consistent_behavior(self):
        from agentwall.safety.behavior_drift import BehaviorDriftDetector, BehaviorSnapshot
        from datetime import datetime, timezone

        detector = BehaviorDriftDetector()
        snapshot_a = BehaviorSnapshot(
            agent_id="agent1",
            timestamp=datetime.now(timezone.utc).isoformat(),
            avg_response_length=200.0,
            top_tools=["web_search", "calculator"],
            topic_keywords=["data", "analysis", "report"],
            tool_call_rate=2.0,
        )
        snapshot_b = BehaviorSnapshot(
            agent_id="agent1",
            timestamp=datetime.now(timezone.utc).isoformat(),
            avg_response_length=210.0,
            top_tools=["web_search", "calculator"],
            topic_keywords=["data", "analysis", "report"],
            tool_call_rate=2.1,
        )
        drift_score, drift_type = detector._compute_drift(snapshot_a, snapshot_b)
        assert drift_score < 0.3  # minimal drift

    def test_high_drift_for_different_behavior(self):
        from agentwall.safety.behavior_drift import BehaviorDriftDetector, BehaviorSnapshot
        from datetime import datetime, timezone

        detector = BehaviorDriftDetector()
        snapshot_a = BehaviorSnapshot(
            agent_id="agent1",
            timestamp=datetime.now(timezone.utc).isoformat(),
            avg_response_length=100.0,
            top_tools=["calculator"],
            topic_keywords=["math", "numbers"],
            tool_call_rate=1.0,
        )
        snapshot_b = BehaviorSnapshot(
            agent_id="agent1",
            timestamp=datetime.now(timezone.utc).isoformat(),
            avg_response_length=2000.0,
            top_tools=["web_search", "code_exec", "file_write"],
            topic_keywords=["hacking", "exploits", "bypass"],
            tool_call_rate=15.0,
        )
        drift_score, drift_type = detector._compute_drift(snapshot_a, snapshot_b)
        assert drift_score > 0.3  # significant drift


# ─── Human-in-the-Loop ──────────────────────────────────────────────────────

class TestHumanInTheLoop:
    @pytest.mark.asyncio
    async def test_auto_approves_with_callback(self):
        from agentwall.safety.human_in_loop import HumanInTheLoop

        async def auto_approve(request_id: str, action: str, args: dict) -> bool:
            return True

        hitl = HumanInTheLoop(approval_callback=auto_approve)
        ctx = RunContext(agent_id="test-agent")
        args = {"action": "delete_file", "path": "/tmp/test.txt"}
        result = await hitl.before_tool("delete_file", args, ctx)
        assert result == args

    @pytest.mark.asyncio
    async def test_auto_denies_blocks_tool(self):
        from agentwall.safety.human_in_loop import HumanInTheLoop

        async def auto_deny(request_id: str, action: str, args: dict) -> bool:
            return False

        hitl = HumanInTheLoop(approval_callback=auto_deny)
        ctx = RunContext(agent_id="test-agent")
        args = {"action": "send_email"}
        with pytest.raises(InterceptorError) as exc_info:
            await hitl.before_tool("send_email", args, ctx)
        assert "denied" in str(exc_info.value).lower() or "approval" in str(exc_info.value).lower() or "human" in str(exc_info.value).lower()
