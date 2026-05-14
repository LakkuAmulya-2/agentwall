"""
Advanced tests for multi-agent coordination.
Tests: priority queues, Redis backend, resource locking, conflict resolution,
saga pattern, agent registry, health monitoring, broadcast messaging.
"""
from __future__ import annotations

import asyncio
import time

import pytest

from agentwall.core.context import RunContext
from agentwall.core.event_bus import reset_bus
from agentwall.core.interceptor import InterceptorError
from agentwall.coordination.multi_agent import (
    AgentMessage,
    AgentRegistration,
    AgentStatus,
    ConflictStrategy,
    InMemoryStateBackend,
    MessagePriority,
    MultiAgentCoordinator,
    PriorityMessageQueue,
    StateEntry,
)


@pytest.fixture(autouse=True)
def fresh_bus():
    reset_bus()
    yield
    reset_bus()


@pytest.fixture
def coordinator():
    return MultiAgentCoordinator(lock_timeout_seconds=5.0)


# ─── AgentMessage ────────────────────────────────────────────────────────────

class TestAgentMessage:
    def test_message_not_expired_immediately(self):
        msg = AgentMessage("a", "b", "test", {}, ttl_seconds=60.0)
        assert not msg.is_expired()

    def test_message_expires_after_ttl(self):
        msg = AgentMessage("a", "b", "test", {}, ttl_seconds=0.001)
        time.sleep(0.05)  # 50ms — reliable on Windows
        assert msg.is_expired()

    def test_message_has_unique_id(self):
        msg1 = AgentMessage("a", "b", "test", {})
        msg2 = AgentMessage("a", "b", "test", {})
        assert msg1.message_id != msg2.message_id

    def test_to_dict_contains_required_fields(self):
        msg = AgentMessage("sender", "receiver", "task_update", {"status": "done"})
        d = msg.to_dict()
        assert d["from"] == "sender"
        assert d["to"] == "receiver"
        assert d["type"] == "task_update"
        assert "message_id" in d
        assert "priority" in d


# ─── PriorityMessageQueue ────────────────────────────────────────────────────

class TestPriorityMessageQueue:
    def test_enqueue_and_dequeue(self):
        q = PriorityMessageQueue()
        msg = AgentMessage("a", "b", "test", {})
        q.enqueue(msg)
        msgs = q.dequeue_all("b")
        assert len(msgs) == 1
        assert msgs[0].message_id == msg.message_id

    def test_higher_priority_delivered_first(self):
        q = PriorityMessageQueue()
        low = AgentMessage("a", "b", "low", {}, priority=MessagePriority.LOW)
        urgent = AgentMessage("a", "b", "urgent", {}, priority=MessagePriority.URGENT)
        normal = AgentMessage("a", "b", "normal", {}, priority=MessagePriority.NORMAL)
        q.enqueue(low)
        q.enqueue(normal)
        q.enqueue(urgent)
        msgs = q.dequeue_all("b")
        assert msgs[0].priority == MessagePriority.URGENT
        assert msgs[-1].priority == MessagePriority.LOW

    def test_expired_messages_discarded(self):
        q = PriorityMessageQueue()
        expired = AgentMessage("a", "b", "old", {}, ttl_seconds=0.001)
        valid = AgentMessage("a", "b", "new", {}, ttl_seconds=60.0)
        q.enqueue(expired)
        q.enqueue(valid)
        time.sleep(0.05)  # 50ms — reliable on Windows
        msgs = q.dequeue_all("b")
        assert len(msgs) == 1
        assert msgs[0].message_id == valid.message_id

    def test_broadcast_messages_delivered_to_all(self):
        q = PriorityMessageQueue()
        broadcast = AgentMessage("a", "*", "announce", {})
        q.enqueue(broadcast)
        msgs_b = q.dequeue_all("b")
        assert len(msgs_b) == 1

    def test_pending_count(self):
        q = PriorityMessageQueue()
        q.enqueue(AgentMessage("a", "b", "t1", {}))
        q.enqueue(AgentMessage("a", "b", "t2", {}))
        assert q.pending_count("b") == 2

    def test_dequeue_clears_queue(self):
        q = PriorityMessageQueue()
        q.enqueue(AgentMessage("a", "b", "test", {}))
        q.dequeue_all("b")
        assert q.pending_count("b") == 0


# ─── InMemoryStateBackend ────────────────────────────────────────────────────

class TestInMemoryStateBackend:
    @pytest.mark.asyncio
    async def test_set_and_get(self):
        backend = InMemoryStateBackend()
        entry = StateEntry(key="k1", value="hello", owner="agent-1")
        await backend.set("k1", entry)
        result = await backend.get("k1")
        assert result is not None
        assert result.value == "hello"

    @pytest.mark.asyncio
    async def test_get_nonexistent_returns_none(self):
        backend = InMemoryStateBackend()
        result = await backend.get("nonexistent")
        assert result is None

    @pytest.mark.asyncio
    async def test_delete(self):
        backend = InMemoryStateBackend()
        entry = StateEntry(key="k1", value="v1", owner="a")
        await backend.set("k1", entry)
        await backend.delete("k1")
        assert await backend.get("k1") is None

    @pytest.mark.asyncio
    async def test_keys(self):
        backend = InMemoryStateBackend()
        await backend.set("k1", StateEntry(key="k1", value=1, owner="a"))
        await backend.set("k2", StateEntry(key="k2", value=2, owner="a"))
        keys = await backend.keys()
        assert "k1" in keys
        assert "k2" in keys


# ─── StateEntry ──────────────────────────────────────────────────────────────

class TestStateEntry:
    def test_not_locked_by_default(self):
        entry = StateEntry(key="k", value="v", owner="a")
        assert not entry.is_locked()

    def test_locked_when_lock_set(self):
        entry = StateEntry(
            key="k", value="v", owner="a",
            locked_by="agent-1",
            lock_expires=time.monotonic() + 60.0,
        )
        assert entry.is_locked()

    def test_lock_auto_expires(self):
        entry = StateEntry(
            key="k", value="v", owner="a",
            locked_by="agent-1",
            lock_expires=time.monotonic() - 1.0,  # already expired
        )
        assert not entry.is_locked()
        assert entry.locked_by is None  # auto-cleared

    def test_record_change_adds_to_history(self):
        entry = StateEntry(key="k", value="old", owner="a")
        entry.record_change("agent-1", "old", "new")
        assert len(entry.history) == 1
        assert entry.history[0]["agent"] == "agent-1"


# ─── MultiAgentCoordinator ───────────────────────────────────────────────────

class TestMultiAgentCoordinator:
    @pytest.mark.asyncio
    async def test_before_llm_passes_with_no_messages(self, coordinator):
        ctx = RunContext(agent_id="agent-1")
        messages = [{"role": "user", "content": "Hello"}]
        result = await coordinator.before_llm(messages, ctx)
        assert result == messages

    @pytest.mark.asyncio
    async def test_coordination_message_injected(self, coordinator):
        coordinator.send_message("agent-2", "agent-1", "task_update", {"status": "done"})
        ctx = RunContext(agent_id="agent-1")
        messages = [{"role": "user", "content": "Hello"}]
        result = await coordinator.before_llm(messages, ctx)
        # Should have injected coordination message
        assert len(result) > 1
        coord_msg = result[-1]
        assert coord_msg["role"] == "system"
        assert "coordination" in coord_msg["content"].lower()

    @pytest.mark.asyncio
    async def test_resource_lock_prevents_concurrent_access(self, coordinator):
        ctx1 = RunContext(agent_id="agent-1")
        ctx2 = RunContext(agent_id="agent-2")
        # Agent 1 acquires lock
        await coordinator.before_tool("query_db", {"resource": "database"}, ctx1)
        # Agent 2 should be blocked
        with pytest.raises(InterceptorError) as exc_info:
            await coordinator.before_tool("query_db", {"resource": "database"}, ctx2)
        assert "locked" in str(exc_info.value).lower()

    @pytest.mark.asyncio
    async def test_lock_released_after_tool(self, coordinator):
        ctx1 = RunContext(agent_id="agent-1")
        ctx2 = RunContext(agent_id="agent-2")
        # Agent 1 acquires and releases lock
        await coordinator.before_tool("query_db", {"resource": "db"}, ctx1)
        await coordinator.after_tool("query_db", "result", ctx1)
        # Agent 2 should now succeed
        await coordinator.before_tool("query_db", {"resource": "db"}, ctx2)

    @pytest.mark.asyncio
    async def test_shared_state_set_and_get(self, coordinator):
        await coordinator.set_shared_state("config", {"key": "value"}, owner="agent-1")
        result = await coordinator.get_shared_state("config")
        assert result == {"key": "value"}

    @pytest.mark.asyncio
    async def test_last_write_wins_conflict_strategy(self, coordinator):
        coordinator._conflict_strategy = ConflictStrategy.LAST_WRITE_WINS
        await coordinator.set_shared_state("key", "first", owner="agent-1")
        await coordinator.set_shared_state("key", "second", owner="agent-2")
        result = await coordinator.get_shared_state("key")
        assert result == "second"

    @pytest.mark.asyncio
    async def test_first_write_wins_conflict_strategy(self, coordinator):
        coordinator._conflict_strategy = ConflictStrategy.FIRST_WRITE_WINS
        await coordinator.set_shared_state("key", "first", owner="agent-1")
        await coordinator.set_shared_state("key", "second", owner="agent-2")
        result = await coordinator.get_shared_state("key")
        assert result == "first"

    @pytest.mark.asyncio
    async def test_merge_conflict_strategy(self, coordinator):
        coordinator._conflict_strategy = ConflictStrategy.MERGE
        await coordinator.set_shared_state("config", {"a": 1}, owner="agent-1")
        await coordinator.set_shared_state("config", {"b": 2}, owner="agent-2")
        result = await coordinator.get_shared_state("config")
        assert result == {"a": 1, "b": 2}

    @pytest.mark.asyncio
    async def test_reject_conflict_strategy(self, coordinator):
        coordinator._conflict_strategy = ConflictStrategy.REJECT
        await coordinator.set_shared_state("key", "first", owner="agent-1")
        with pytest.raises(InterceptorError):
            await coordinator.set_shared_state("key", "second", owner="agent-2")

    @pytest.mark.asyncio
    async def test_state_history_tracked(self, coordinator):
        await coordinator.set_shared_state("key", "v1", owner="agent-1")
        await coordinator.set_shared_state("key", "v2", owner="agent-2")
        history = await coordinator.get_state_history("key")
        assert len(history) >= 1

    @pytest.mark.asyncio
    async def test_delete_shared_state(self, coordinator):
        await coordinator.set_shared_state("temp", "value", owner="agent-1")
        await coordinator.delete_shared_state("temp")
        result = await coordinator.get_shared_state("temp")
        assert result is None

    def test_send_message_returns_id(self, coordinator):
        msg_id = coordinator.send_message("a", "b", "test", {"data": 1})
        assert isinstance(msg_id, str)
        assert len(msg_id) > 0

    def test_broadcast_sends_to_all(self, coordinator):
        msg_id = coordinator.broadcast("a", "announce", {"msg": "hello"})
        assert isinstance(msg_id, str)

    def test_register_agent(self, coordinator):
        reg = coordinator.register_agent("agent-1", role="admin", capabilities=["search", "write"])
        assert reg.agent_id == "agent-1"
        assert reg.role == "admin"
        assert "search" in reg.capabilities

    def test_get_healthy_agents(self, coordinator):
        coordinator.register_agent("agent-1")
        coordinator.register_agent("agent-2")
        coordinator._heartbeat("agent-1")
        coordinator._heartbeat("agent-2")
        healthy = coordinator.get_healthy_agents()
        assert "agent-1" in healthy
        assert "agent-2" in healthy

    def test_get_agents_with_capability(self, coordinator):
        coordinator.register_agent("search-agent", capabilities=["web_search"])
        coordinator.register_agent("calc-agent", capabilities=["calculator"])
        coordinator._heartbeat("search-agent")
        coordinator._heartbeat("calc-agent")
        agents = coordinator.get_agents_with_capability("web_search")
        assert "search-agent" in agents
        assert "calc-agent" not in agents

    def test_get_topology(self, coordinator):
        coordinator.register_agent("agent-1", role="standard")
        coordinator._heartbeat("agent-1")
        topology = coordinator.get_topology()
        assert "agents" in topology
        assert topology["total_agents"] >= 1

    def test_begin_saga(self, coordinator):
        saga_id = coordinator.begin_saga([
            {"agent_id": "db-agent", "action": "reserve", "compensate": "release"},
            {"agent_id": "pay-agent", "action": "charge", "compensate": "refund"},
        ])
        assert isinstance(saga_id, str)
        status = coordinator.get_saga_status(saga_id)
        assert status is not None
        assert status["status"] == "running"
        assert len(status["steps"]) == 2

    def test_complete_saga_step(self, coordinator):
        saga_id = coordinator.begin_saga([
            {"agent_id": "a", "action": "step1", "compensate": "undo1"},
        ])
        done = coordinator.complete_saga_step(saga_id, 0, result="ok")
        assert done is True
        status = coordinator.get_saga_status(saga_id)
        assert status["status"] == "completed"

    @pytest.mark.asyncio
    async def test_compensate_saga_sends_messages(self, coordinator):
        saga_id = coordinator.begin_saga([
            {"agent_id": "db-agent", "action": "reserve", "compensate": "release"},
        ])
        coordinator.complete_saga_step(saga_id, 0, result="reserved")
        await coordinator.compensate_saga(saga_id)
        # Compensation message should be queued for db-agent
        msgs = coordinator._message_queue.dequeue_all("db-agent")
        assert any(m.message_type == "saga_compensate" for m in msgs)

    def test_get_saga_status_nonexistent(self, coordinator):
        result = coordinator.get_saga_status("nonexistent-saga")
        assert result is None

    @pytest.mark.asyncio
    async def test_health_monitor_detects_unresponsive_agent(self, coordinator):
        coordinator.register_agent("slow-agent")
        coordinator._agents["slow-agent"].status = AgentStatus.RUNNING
        # Set last heartbeat to far in the past
        coordinator._agents["slow-agent"].last_heartbeat = time.monotonic() - 1000.0
        # Check health
        assert not coordinator._agents["slow-agent"].is_healthy(60.0)

    @pytest.mark.asyncio
    async def test_before_llm_auto_registers_unknown_agent(self, coordinator):
        ctx = RunContext(agent_id="unknown-agent")
        messages = [{"role": "user", "content": "Hello"}]
        await coordinator.before_llm(messages, ctx)
        assert "unknown-agent" in coordinator._agents

    @pytest.mark.asyncio
    async def test_coordinator_gracefully_handles_errors(self, coordinator):
        """Coordinator should not crash agent execution on internal errors."""
        ctx = RunContext(agent_id="agent-1")
        # Even with a broken backend, should not raise
        coordinator._backend = None  # type: ignore
        messages = [{"role": "user", "content": "Hello"}]
        # Should not raise (graceful degradation)
        result = await coordinator.before_llm(messages, ctx)
        assert result is not None
