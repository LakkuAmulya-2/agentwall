"""Tests for the Trust module: trust scoring, attestation, zero-trust."""
import pytest
import tempfile
import os
from agentwall.core.context import RunContext
from agentwall.core.interceptor import InterceptorError
from agentwall.core.event_bus import reset_bus


@pytest.fixture(autouse=True)
def fresh_bus():
    reset_bus()
    yield
    reset_bus()


# ─── Trust Score Manager ─────────────────────────────────────────────────────

class TestTrustScoreManager:
    def test_new_agent_starts_at_80(self):
        from agentwall.trust.trust_score import TrustScoreManager
        with tempfile.TemporaryDirectory() as tmpdir:
            tsm = TrustScoreManager(os.path.join(tmpdir, "trust.json"))
            record = tsm.get_score("new-agent")
            assert record.trust_score == 80.0
            # 80 is MEDIUM (HIGH requires >= 85)
            assert record.trust_level == "MEDIUM"

    def test_trust_level_thresholds(self):
        from agentwall.trust.trust_score import TrustRecord
        high_rec = TrustRecord(agent_id="a", trust_score=90.0)
        med_rec = TrustRecord(agent_id="a", trust_score=65.0)
        low_rec = TrustRecord(agent_id="a", trust_score=40.0)
        unt_rec = TrustRecord(agent_id="a", trust_score=20.0)
        assert high_rec.trust_level == "HIGH"
        assert med_rec.trust_level == "MEDIUM"
        assert low_rec.trust_level == "LOW"
        assert unt_rec.trust_level == "UNTRUSTED"

    def test_clean_runs_maintain_score(self):
        from agentwall.trust.trust_score import TrustScoreManager
        with tempfile.TemporaryDirectory() as tmpdir:
            tsm = TrustScoreManager(os.path.join(tmpdir, "trust.json"))

            class CleanCtx:
                threats = []
                policy_violations = 0

            for _ in range(5):
                tsm.record_run("good-agent", CleanCtx())

            record = tsm.get_score("good-agent")
            assert record.total_runs == 5
            assert record.clean_runs == 5
            assert record.trust_score >= 60.0

    def test_threats_lower_score(self):
        from agentwall.trust.trust_score import TrustScoreManager
        with tempfile.TemporaryDirectory() as tmpdir:
            tsm = TrustScoreManager(os.path.join(tmpdir, "trust.json"))

            class ThreatCtx:
                threats = [{"type": "injection_detected"}, {"type": "injection_detected"}]
                policy_violations = 0

            for _ in range(3):
                tsm.record_run("bad-agent", ThreatCtx())

            record = tsm.get_score("bad-agent")
            assert record.threat_incidents > 0
            # Score should be penalized
            assert record.trust_score < 80.0

    def test_manual_adjust(self):
        from agentwall.trust.trust_score import TrustScoreManager
        with tempfile.TemporaryDirectory() as tmpdir:
            tsm = TrustScoreManager(os.path.join(tmpdir, "trust.json"))
            rec = tsm.adjust("some-agent", delta=-30.0, reason="policy violation")
            assert rec.trust_score == 50.0  # 80 - 30

    def test_scores_persist_to_disk(self):
        from agentwall.trust.trust_score import TrustScoreManager
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "trust.json")
            tsm1 = TrustScoreManager(path)
            tsm1.adjust("agent-x", delta=-10.0)
            assert tsm1.get_score("agent-x").trust_score == 70.0

            # Reload from disk
            tsm2 = TrustScoreManager(path)
            assert tsm2.get_score("agent-x").trust_score == 70.0

    def test_all_scores_returns_list(self):
        from agentwall.trust.trust_score import TrustScoreManager
        with tempfile.TemporaryDirectory() as tmpdir:
            tsm = TrustScoreManager(os.path.join(tmpdir, "trust.json"))
            tsm.get_score("agent-a")
            tsm.get_score("agent-b")
            scores = tsm.all_scores()
            assert len(scores) == 2
            assert all("trust_score" in s for s in scores)


# ─── Attestation ─────────────────────────────────────────────────────────────

class TestAttestation:
    def test_issues_certificate_for_clean_run(self):
        from agentwall.trust.attestation import issue_attestation
        ctx = RunContext(agent_id="safe-agent", agent_role="standard")
        cert = issue_attestation(ctx)
        assert cert.run_id == ctx.run_id
        assert cert.agent_id == "safe-agent"
        assert cert.threat_count == 0
        assert cert.passed() is True

    def test_certificate_signature_verifies(self):
        from agentwall.trust.attestation import issue_attestation
        ctx = RunContext(agent_id="safe-agent", agent_role="standard")
        cert = issue_attestation(ctx)
        assert cert.verify_signature() is True

    def test_tampered_certificate_fails_verification(self):
        from agentwall.trust.attestation import issue_attestation
        ctx = RunContext(agent_id="safe-agent", agent_role="standard")
        cert = issue_attestation(ctx)
        # Tamper with the certificate
        cert.threat_count = 99
        assert cert.verify_signature() is False

    def test_threats_mark_compliance_failed(self):
        from agentwall.trust.attestation import issue_attestation
        ctx = RunContext(agent_id="risky-agent", agent_role="standard")
        ctx.threats.append({"type": "injection_detected", "severity": "critical"})
        cert = issue_attestation(ctx)
        assert cert.threat_count == 1
        assert cert.no_injection_detected is False
        assert cert.passed() is False

    def test_certificate_to_dict_contains_compliance(self):
        from agentwall.trust.attestation import issue_attestation
        ctx = RunContext(agent_id="test-agent", agent_role="standard")
        cert = issue_attestation(ctx)
        d = cert.to_dict()
        assert "compliance" in d
        assert "events_hash" in d
        assert "certificate_signature" in d

    def test_event_log_hashed_in_certificate(self):
        from agentwall.trust.attestation import issue_attestation
        ctx = RunContext(agent_id="agent", agent_role="standard")
        events = [{"type": "AGENT_START", "run_id": ctx.run_id}]
        cert = issue_attestation(ctx, event_log=events)
        assert cert.events_hash != ""
        assert len(cert.events_hash) == 64  # SHA-256 hex


# ─── Zero-Trust Gateway ──────────────────────────────────────────────────────

class TestZeroTrustGateway:
    @pytest.mark.asyncio
    async def test_valid_agent_passes(self):
        from agentwall.trust.zero_trust import ZeroTrustGateway, ZeroTrustPolicy
        policy = ZeroTrustPolicy(require_agent_id=True, require_role=True)
        gateway = ZeroTrustGateway(policy)
        ctx = RunContext(agent_id="my-agent", agent_role="standard")
        messages = [{"role": "user", "content": "Hello"}]
        result = await gateway.before_llm(messages, ctx)
        assert result == messages

    @pytest.mark.asyncio
    async def test_anonymous_agent_rejected(self):
        from agentwall.trust.zero_trust import ZeroTrustGateway, ZeroTrustPolicy
        policy = ZeroTrustPolicy(require_agent_id=True, require_role=False)
        gateway = ZeroTrustGateway(policy)
        ctx = RunContext(agent_id="unknown", agent_role="standard")
        messages = [{"role": "user", "content": "Hello"}]
        with pytest.raises(InterceptorError) as exc_info:
            await gateway.before_llm(messages, ctx)
        assert "anonymous" in str(exc_info.value).lower() or "zero-trust" in str(exc_info.value).lower()

    @pytest.mark.asyncio
    async def test_invalid_role_rejected(self):
        from agentwall.trust.zero_trust import ZeroTrustGateway, ZeroTrustPolicy
        policy = ZeroTrustPolicy(require_agent_id=False, require_role=True,
                                  allowed_roles=["admin", "standard"])
        gateway = ZeroTrustGateway(policy)
        ctx = RunContext(agent_id="my-agent", agent_role="superuser_evil")
        messages = [{"role": "user", "content": "Hello"}]
        with pytest.raises(InterceptorError) as exc_info:
            await gateway.before_llm(messages, ctx)
        assert "role" in str(exc_info.value).lower()

    @pytest.mark.asyncio
    async def test_unauthorized_tool_blocked(self):
        from agentwall.trust.zero_trust import ZeroTrustGateway, ZeroTrustPolicy
        policy = ZeroTrustPolicy(
            require_agent_id=False, require_role=False,
            enforce_min_privilege=True,
        )
        gateway = ZeroTrustGateway(policy)
        ctx = RunContext(agent_id="my-agent", agent_role="readonly")
        # "web_search" is in "network" category; readonly has empty permissions
        with pytest.raises(InterceptorError) as exc_info:
            await gateway.before_tool("web_search", {"query": "test"}, ctx)
        assert "privilege" in str(exc_info.value).lower() or "authorized" in str(exc_info.value).lower()

    @pytest.mark.asyncio
    async def test_access_log_records_tool_calls(self):
        from agentwall.trust.zero_trust import ZeroTrustGateway, ZeroTrustPolicy
        policy = ZeroTrustPolicy(
            require_agent_id=False, require_role=False,
            enforce_min_privilege=False, log_all_accesses=True,
        )
        gateway = ZeroTrustGateway(policy)
        ctx = RunContext(agent_id="my-agent", agent_role="standard")
        await gateway.before_tool("web_search", {"query": "test"}, ctx)
        log = gateway.get_access_log()
        assert len(log) == 1
        assert log[0]["tool"] == "web_search"

    @pytest.mark.asyncio
    async def test_no_agent_id_check_when_disabled(self):
        from agentwall.trust.zero_trust import ZeroTrustGateway, ZeroTrustPolicy
        policy = ZeroTrustPolicy(require_agent_id=False, require_role=False,
                                  enforce_min_privilege=False)
        gateway = ZeroTrustGateway(policy)
        ctx = RunContext(agent_id="unknown", agent_role="some_random_role")
        messages = [{"role": "user", "content": "Hi"}]
        # Should not raise
        result = await gateway.before_llm(messages, ctx)
        assert result == messages


# ─── Watermark ───────────────────────────────────────────────────────────────

class TestWatermark:
    def test_encode_and_verify_watermark(self):
        from agentwall.observability.watermark import _encode_watermark, verify_watermark
        wm = _encode_watermark("agent-123", "run-abcd")
        text = "Hello world\n" + wm
        result = verify_watermark(text)
        assert result is not None
        assert result.get("verified") is True

    def test_tampered_watermark_detected(self):
        from agentwall.observability.watermark import _encode_watermark, verify_watermark
        wm = _encode_watermark("agent-123", "run-abcd")
        # Tamper with signature
        tampered_wm = wm[:-3] + "xyz"
        result = verify_watermark("Hello\n" + tampered_wm)
        assert result is None or result.get("verified") is False

    def test_strip_watermark_removes_marker(self):
        from agentwall.observability.watermark import _encode_watermark, strip_watermark
        wm = _encode_watermark("agent-123", "run-abcd")
        text = "Hello world\n" + wm
        stripped = strip_watermark(text)
        assert "<!-- aw:" not in stripped
        assert "Hello world" in stripped

    def test_no_watermark_returns_none(self):
        from agentwall.observability.watermark import verify_watermark
        result = verify_watermark("Plain text with no watermark.")
        assert result is None

    @pytest.mark.asyncio
    async def test_interceptor_appends_watermark(self):
        from agentwall.observability.watermark import OutputWatermarkInterceptor, verify_watermark
        interceptor = OutputWatermarkInterceptor(enabled=True)
        ctx = RunContext(agent_id="my-agent")
        response = "Agent response here."
        result = await interceptor.after_llm(response, ctx)
        assert "<!-- aw:" in result
        verified = verify_watermark(result)
        assert verified is not None
        assert verified.get("verified") is True


# ─── Data Provenance ─────────────────────────────────────────────────────────

class TestProvenance:
    def test_track_data_creates_record(self):
        from agentwall.observability.provenance import ProvenanceTracker
        tracker = ProvenanceTracker()
        record = tracker.track("User email: alice@example.com", source="user_input", sensitivity="confidential")
        assert record.data_id.startswith("data-")
        assert record.sensitivity == "confidential"
        assert record.content_hash != ""

    def test_lineage_records_access(self):
        from agentwall.observability.provenance import ProvenanceTracker
        tracker = ProvenanceTracker()
        record = tracker.track("Medical record", source="ehr_db", sensitivity="restricted")
        tracker.record_access(record.data_id, agent_id="researcher", purpose="summarize")
        report = tracker.lineage_report(record.data_id)
        assert "researcher" in report["accessed_by"]

    def test_boundary_crossing_allowed_for_same_level(self):
        from agentwall.observability.provenance import ProvenanceTracker
        tracker = ProvenanceTracker()
        record = tracker.track("public data", source="web", sensitivity="public")
        # Admin role can access everything
        assert tracker.can_cross_boundary(record.data_id, from_role="standard", to_role="standard") is True

    def test_boundary_crossing_blocked_for_lower_clearance(self):
        from agentwall.observability.provenance import ProvenanceTracker
        tracker = ProvenanceTracker()
        record = tracker.track("Secret medical data", source="ehr", sensitivity="restricted")
        # readonly role (clearance=0) cannot access restricted (level=3)
        assert tracker.can_cross_boundary(record.data_id, from_role="admin", to_role="readonly") is False

    def test_full_report_returns_all_records(self):
        from agentwall.observability.provenance import ProvenanceTracker
        tracker = ProvenanceTracker()
        tracker.track("data1", source="s1")
        tracker.track("data2", source="s2")
        tracker.track("data3", source="s3")
        report = tracker.full_report()
        assert len(report) == 3

    def test_transform_recorded_in_lineage(self):
        from agentwall.observability.provenance import ProvenanceTracker
        tracker = ProvenanceTracker()
        record = tracker.track("raw data", source="sensor")
        tracker.record_transform(record.data_id, agent_id="processor", transformation="normalize")
        report = tracker.lineage_report(record.data_id)
        assert "normalize" in report["transformations"]
