"""Tests for observability module."""
import json
import os
import pytest
import tempfile
from agentwall.observability.audit_log import AuditLogHandler, verify_audit_log
from agentwall.core.event_bus import AgentWallEvent, EventType, reset_bus


@pytest.fixture(autouse=True)
def fresh_bus():
    reset_bus()
    yield
    reset_bus()


class TestAuditLog:
    @pytest.mark.asyncio
    async def test_events_written_to_file(self):
        with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as f:
            path = f.name
        try:
            handler = AuditLogHandler(path)
            event = AgentWallEvent(
                event_type=EventType.AGENT_START,
                agent_id="test-agent",
                run_id="test-run",
            )
            await handler.handle(event)
            handler.close()

            with open(path, encoding="utf-8") as f:
                lines = [l for l in f if l.strip()]
            assert len(lines) == 1
            record = json.loads(lines[0])
            assert record["agent_id"] == "test-agent"
            assert record["event_type"] == "agent.start"
            assert "hash" in record
        finally:
            os.unlink(path)

    @pytest.mark.asyncio
    async def test_chain_hash_integrity(self):
        with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as f:
            path = f.name
        try:
            handler = AuditLogHandler(path)
            for i in range(5):
                event = AgentWallEvent(
                    event_type=EventType.STEP_START,
                    agent_id="agent",
                    run_id=f"run-{i}",
                )
                await handler.handle(event)
            handler.close()

            valid, errors = verify_audit_log(path)
            assert valid, f"Chain verification failed: {errors}"
        finally:
            os.unlink(path)

    @pytest.mark.asyncio
    async def test_tampered_log_detected(self):
        import os as _os
        fd, path = tempfile.mkstemp(suffix=".jsonl")
        with _os.fdopen(fd, "w", encoding="utf-8") as f:
            # Write a fake record without proper chain
            f.write(json.dumps({
                "event_id": "fake", "event_type": "agent.start",
                "agent_id": "a", "run_id": "r", "severity": "info",
                "timestamp": "2026-01-01T00:00:00Z", "payload": {},
                "prev_hash": "GENESIS",
                "hash": "badhash123"
            }) + "\n")

        try:
            valid, errors = verify_audit_log(path)
            assert not valid
            assert len(errors) > 0
        finally:
            os.unlink(path)
