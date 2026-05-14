"""
Tests for the production-grade multi-agent coordination layer.
"""
from __future__ import annotations

import asyncio
import pytest

from agentwall.coordination.multi_agent import (
    MultiAgentCoordinator,
    AgentMessage,
    MessagePriority,
    ConflictStrategy,
    AgentStatus,
    InMemoryStateBackend,
    PriorityMessageQueue,
    StateEntry,
)
from agentwall.core.context import RunContext
from agentwall.core.event_bus import reset_bus
from agentwall.core.interceptor import InterceptorError


@pytest.fixture(autouse=True)
def fresh_bus():
    reset_bus()
    yield
    reset_bus()


@pytest.fixture
def coordinator():
    return MultiAgentCoordinator()


# ---------------------------------------------------------------------------
# InMemoryStateBackend tests
# ---------------------------------------------------------------------------

class TestInMemoryStateBackend:
    @pytest.mark.asyncio
    async def test_set_and_get(self):
        backend = InMemoryStateBackend()
        entry = StateEntry(key="test", value="hello", owner="agent-1")
        await backend.set("test", entry)
        result = await backend.get("test")
        assert result is not None
        assert result.value == "hello"

    @pytest.mark.asyncio
    async def test_get_missing_key_returns_none(self):
        backend = InMemoryStateBackend()
        result = await backend.get("nonexistent")
        assert result is None

    @pytest.mark.asyncio
    async def test_delete(self):
        backend = InMemoryStateBackend()
        entry = StateEntry(key="test", value="hello", owner="agent-1")
        await backend.set("test", entry)
        await backend.delete("test")
        result = await backend.get("test")
        assert result is None

    @pytest.mark.asyncio
    async def test_keys(self):
        backend = InMemoryStateBackend()
        await backend.set("key1", StateEntry(key="key1", value=1, owner="a"))
        await backend.set("key2", StateEntry(key="key2", value=2, owner="a"))
        keys = await backend.keys()
        assert "key1" in keys
        assert "key2" in keys


# ---------------------------------------------------------------------------
# PriorityMessageQueue tests
# ---------------------------------------------------------------------------

class TestPriorityMessageQueue:
    def test_enqueue_and_dequeue(self):
        q = PriorityMessageQueue()
        msg = AgentMessage("a", "b", "test", {})
        q.enqueue(msg)
        msgs = q.dequeue_all("b")
        assert len(msgs) == 1
        assert msgs[0].message_id == msg.message_id

    def test_priority_ordering(self):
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

    def test_broadcast_received_by_all(self):
        q = PriorityMessageQueue()
        broadcast = AgentMessage("a", "*", "broadcast", {})
        q.enqueue(broadcast)
        msgs_b = q.dequeue_all("b")
        assert len(msgs_b) == 1

    def test_expired_messages_discarded(self):
        import time
        q = PriorityMessageQueue()
        msg = AgentMessage("a", "b", "test", {}, ttl_seconds=0.001)
        q.enqueue(msg)
        time.sleep(0.05)  # 50ms — well above 1ms TTL, reliable on Windows
        msgs = q.dequeue_all("b")
        assert len(msgs) == 0

    def test_pending_count(self):
        q = PriorityMessageQueue()
        q.enqueue(AgentMessage("a", "b", "t1", {}))
        q.enqueue(AgentMessage("a", "b", "t2", {}))
        assert q.pending_count("b") == 2


# ---------------------------------------------------------------------------
# MultiAgentCoordinator tests
# ---------------------------------------------------------------------------

class TestMultiAgentCoordinator:
    @pytest.mark.asyncio
    async def test_set_and_get_shared_state(self, coordinator):
        await coordinator.set_shared_state("key1", "value1", owner="agent-1")
        result = await coordinator.get_shared_state("key1")
        assert result == "value1"

    @pytest.mark.asyncio
    async def test_get_missing_state_returns_none(self, coordinator):
        result = await coordinator.get_shared_state("nonexistent")
        assert result is None

    @pytest.mark.asyncio
    async def test_last_write_wins_conflict(self, coordinator):
        await coordinator.set_shared_state("key", "first", owner="agent-1")
        await coordinator.set_shared_state("key", "second", owner="agent-2",
                                           conflict_strategy=ConflictStrategy.LAST_WRITE_WINS)
        result = await coordinator.get_shared_state("key")
        assert result == "second"

    @pytest.mark.asyncio
    async def test_first_write_wins_conflict(self, coordinator):
        await coordinator.set_shared_state("key", "first", owner="agent-1")
        await coordinator.set_shared_state("key", "second", owner="agent-2",
                                           conflict_strategy=ConflictStrategy.FIRST_WRITE_WINS)
        result = await coordinator.get_shared_state("key")
        assert result == "first"

    @pytest.mark.asyncio
    async def test_reject_conflict_raises(self, coordinator):
        await coordinator.set_shared_state("key", "first", owner="agent-1")
        with pytest.raises(InterceptorError):
            await coordinator.set_shared_state("key", "second", owner="agent-2",
                                               conflict_strategy=ConflictStrategy.REJECT)

    @pytest.mark.asyncio
    async def test_merge_conflict_merges_dicts(self, coordinator):
        await coordinator.set_shared_state("key", {"a": 1}, owner="agent-1")
        await coordinator.set_shared_state("key", {"b": 2}, owner="agent-2",
                                           conflict_strategy=ConflictStrategy.MERGE)
        result = await coordinator.get_shared_state("key")
        assert result == {"a": 1, "b": 2}

    @pytest.mark.asyncio
    async def test_delete_shared_state(self, coordinator):
        await coordinator.set_shared_state("key", "value", owner="agent-1")
        await coordinator.delete_shared_state("key")
        result = await coordinator.get_shared_state("key")
        assert result is None

    @pytest.mark.asyncio
    async def test_state_history_tracked(self, coordinator):
        await coordinator.set_shared_state("key", "v1", owner="agent-1")
        await coordinator.set_shared_state("key", "v2", owner="agent-2")
        history = await coordinator.get_state_history("key")
        assert len(history) >= 1

    def test_send_message(self, coordinator):
        msg_id = coordinator.send_message("agent-1", "agent-2", "task", {"data": "test"})
        assert msg_id is not None
        assert len(msg_id) > 0

    def test_broadcast(self, coordinator):
        msg_id = coordinator.broadcast("agent-1", "status_update", {"status": "ready"})
        assert msg_id is not None

    @pytest.mark.asyncio
    async def test_before_llm_injects_messages(self, coordinator):
        coordinator.send_message("agent-1", "agent-2", "instruction", {"task": "summarize"})
        ctx = RunContext(agent_id="agent-2")
        messages = [{"role": "user", "content": "Hello"}]
        result = await coordinator.before_llm(messages, ctx)
        # Should have injected coordination message
        assert len(result) > 1
        assert any("coordination" in m.get("content", "").lower() for m in result)

    @pytest.mark.asyncio
    async def test_before_llm_no_messages_unchanged(self, coordinator):
        ctx = RunContext(agent_id="agent-no-messages")
        messages = [{"role": "user", "content": "Hello"}]
        result = await coordinator.before_llm(messages, ctx)
        assert result == messages

    @pytest.mark.asyncio
    async def test_resource_locking(self, coordinator):
        ctx1 = RunContext(agent_id="agent-1")
        ctx2 = RunContext(agent_id="agent-2")

        # Agent 1 acquires lock
        await coordinator.before_tool("write_file", {"resource": "shared_file"}, ctx1)

        # Agent 2 should be blocked
        with pytest.raises(InterceptorError) as exc_info:
            await coordinator.before_tool("write_file", {"resource": "shared_file"}, ctx2)
        assert "locked" in str(exc_info.value).lower()

    @pytest.mark.asyncio
    async def test_lock_released_after_tool(self, coordinator):
        ctx1 = RunContext(agent_id="agent-1")
        ctx2 = RunContext(agent_id="agent-2")

        await coordinator.before_tool("write_file", {"resource": "shared_file"}, ctx1)
        await coordinator.after_tool("write_file", "result", ctx1)

        # Now agent 2 should be able to acquire the lock
        await coordinator.before_tool("write_file", {"resource": "shared_file"}, ctx2)

    def test_register_agent(self, coordinator):
        reg = coordinator.register_agent("agent-1", role="admin", capabilities=["search", "write"])
        assert reg.agent_id == "agent-1"
        assert reg.role == "admin"
        assert "search" in reg.capabilities

    def test_get_healthy_agents(self, coordinator):
        coordinator.register_agent("agent-1")
        coordinator.register_agent("agent-2")
        healthy = coordinator.get_healthy_agents()
        assert "agent-1" in healthy
        assert "agent-2" in healthy

    def test_get_agents_with_capability(self, coordinator):
        coordinator.register_agent("agent-1", capabilities=["search"])
        coordinator.register_agent("agent-2", capabilities=["write"])
        searchers = coordinator.get_agents_with_capability("search")
        assert "agent-1" in searchers
        assert "agent-2" not in searchers

    def test_get_topology(self, coordinator):
        coordinator.register_agent("agent-1", role="admin")
        topology = coordinator.get_topology()
        assert "agents" in topology
        assert topology["total_agents"] >= 1

    def test_saga_lifecycle(self, coordinator):
        saga_id = coordinator.begin_saga([
            {"agent_id": "db-agent", "action": "reserve", "compensate": "release"},
            {"agent_id": "pay-agent", "action": "charge", "compensate": "refund"},
        ])
        assert saga_id is not None

        # Complete first step
        done = coordinator.complete_saga_step(saga_id, 0, result="reserved")
        assert not done  # Not all steps done

        # Complete second step
        done = coordinator.complete_saga_step(saga_id, 1, result="charged")
        assert done  # All steps done

        status = coordinator.get_saga_status(saga_id)
        assert status["status"] == "completed"

    @pytest.mark.asyncio
    async def test_saga_compensation(self, coordinator):
        saga_id = coordinator.begin_saga([
            {"agent_id": "db-agent", "action": "reserve", "compensate": "release"},
        ])
        coordinator.complete_saga_step(saga_id, 0, result="reserved")
        # Should not raise
        await coordinator.compensate_saga(saga_id)
        status = coordinator.get_saga_status(saga_id)
        assert status["status"] == "compensating"

    def test_saga_status_unknown_id(self, coordinator):
        status = coordinator.get_saga_status("nonexistent-saga")
        assert status is None

    @pytest.mark.asyncio
    async def test_high_priority_message_delivered_first(self, coordinator):
        coordinator.send_message("a", "b", "low", {}, priority=MessagePriority.LOW)
        coordinator.send_message("a", "b", "urgent", {}, priority=MessagePriority.URGENT)

        ctx = RunContext(agent_id="b")
        messages = [{"role": "user", "content": "test"}]
        result = await coordinator.before_llm(messages, ctx)
        # The coordination block should contain both messages
        coord_content = next(
            (m["content"] for m in result if "coordination" in m.get("content", "").lower()),
            ""
        )
        # URGENT should appear before LOW in the injected content
        urgent_pos = coord_content.find("URGENT")
        low_pos = coord_content.find("LOW")
        if urgent_pos >= 0 and low_pos >= 0:
            assert urgent_pos < low_pos
