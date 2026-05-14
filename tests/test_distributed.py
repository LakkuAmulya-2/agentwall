"""
Tests for distributed event bus (Redis/Kafka).
Uses mocked Redis client — no real Redis required.
"""
from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from agentwall.core.event_bus import AgentWallEvent, EventType, reset_bus
from agentwall.core.event_bus_redis import KafkaEventBus, RedisEventBus


@pytest.fixture(autouse=True)
def fresh_bus():
    reset_bus()
    yield
    reset_bus()


def make_mock_redis():
    """Create a mock Redis client."""
    client = MagicMock()
    client.publish = AsyncMock(return_value=1)
    pubsub = MagicMock()
    pubsub.subscribe = AsyncMock()
    pubsub.listen = AsyncMock(return_value=aiter([]))
    client.pubsub = MagicMock(return_value=pubsub)
    return client


async def aiter(items):
    for item in items:
        yield item


class TestRedisEventBus:
    @pytest.mark.asyncio
    async def test_start_and_stop(self):
        redis_client = make_mock_redis()
        bus = RedisEventBus(redis_client, channel="test:events")
        await bus.start()
        assert bus._running
        await bus.stop()
        assert not bus._running

    @pytest.mark.asyncio
    async def test_publish_calls_redis(self):
        redis_client = make_mock_redis()
        bus = RedisEventBus(redis_client, channel="test:events")
        await bus.start()

        event = AgentWallEvent(
            event_type=EventType.AGENT_START,
            agent_id="test-agent",
        )
        await bus.publish(event)
        await asyncio.sleep(0.05)  # let worker process

        redis_client.publish.assert_called()
        call_args = redis_client.publish.call_args
        assert call_args[0][0] == "test:events"

        await bus.stop()

    @pytest.mark.asyncio
    async def test_publish_includes_instance_id(self):
        redis_client = make_mock_redis()
        bus = RedisEventBus(redis_client, channel="test:events", instance_id="inst-123")
        await bus.start()

        event = AgentWallEvent(event_type=EventType.AGENT_START, agent_id="test")
        await bus.publish(event)
        await asyncio.sleep(0.05)

        call_args = redis_client.publish.call_args
        payload = json.loads(call_args[0][1])
        assert payload["_source_instance"] == "inst-123"

        await bus.stop()

    @pytest.mark.asyncio
    async def test_local_handlers_still_called(self):
        redis_client = make_mock_redis()
        bus = RedisEventBus(redis_client, channel="test:events")
        await bus.start()

        received = []

        async def handler(event: AgentWallEvent):
            received.append(event)

        bus.subscribe_all(handler)

        event = AgentWallEvent(event_type=EventType.AGENT_START, agent_id="test")
        await bus.publish(event)
        await asyncio.sleep(0.1)

        assert len(received) == 1
        assert received[0].agent_id == "test"

        await bus.stop()

    @pytest.mark.asyncio
    async def test_redis_failure_falls_back_gracefully(self):
        redis_client = make_mock_redis()
        redis_client.publish = AsyncMock(side_effect=ConnectionError("Redis down"))
        bus = RedisEventBus(redis_client, channel="test:events", fallback_on_error=True)
        await bus.start()

        received = []

        async def handler(event: AgentWallEvent):
            received.append(event)

        bus.subscribe_all(handler)

        event = AgentWallEvent(event_type=EventType.AGENT_START, agent_id="test")
        # Should not raise even with Redis down
        await bus.publish(event)
        await asyncio.sleep(0.1)

        # Local delivery should still work
        assert len(received) == 1

        await bus.stop()

    @pytest.mark.asyncio
    async def test_is_redis_healthy_initially_true(self):
        redis_client = make_mock_redis()
        bus = RedisEventBus(redis_client, channel="test:events")
        await bus.start()
        assert bus.is_redis_healthy()
        await bus.stop()

    @pytest.mark.asyncio
    async def test_is_redis_healthy_false_after_failure(self):
        redis_client = make_mock_redis()
        redis_client.publish = AsyncMock(side_effect=ConnectionError("Redis down"))
        bus = RedisEventBus(redis_client, channel="test:events", fallback_on_error=True)
        await bus.start()

        event = AgentWallEvent(event_type=EventType.AGENT_START, agent_id="test")
        await bus.publish(event)
        await asyncio.sleep(0.1)

        assert not bus.is_redis_healthy()
        await bus.stop()

    def test_deserialize_event(self):
        data = {
            "event_id": "test-id",
            "event_type": "agent.start",
            "agent_id": "my-agent",
            "run_id": "run-123",
            "severity": "info",
            "payload": {"role": "standard"},
            "_source_instance": "other-instance",
        }
        event = RedisEventBus._deserialize(data)
        assert event.event_type == EventType.AGENT_START
        assert event.agent_id == "my-agent"
        assert event.run_id == "run-123"

    def test_deserialize_unknown_event_type(self):
        data = {
            "event_id": "test-id",
            "event_type": "unknown.event.type",
            "agent_id": "my-agent",
            "severity": "info",
            "payload": {},
        }
        event = RedisEventBus._deserialize(data)
        # Should fall back to ANOMALY_DETECTED
        assert event.event_type == EventType.ANOMALY_DETECTED

    @pytest.mark.asyncio
    async def test_cross_instance_events_dispatched(self):
        """Events from other instances should be dispatched to local handlers."""
        redis_client = make_mock_redis()
        bus = RedisEventBus(redis_client, channel="test:events", instance_id="inst-A")
        await bus.start()

        received = []

        async def handler(event: AgentWallEvent):
            received.append(event)

        bus.subscribe_all(handler)

        # Simulate receiving a message from another instance
        other_instance_data = {
            "event_id": "remote-id",
            "event_type": "agent.start",
            "agent_id": "remote-agent",
            "severity": "info",
            "payload": {},
            "_source_instance": "inst-B",  # different instance
        }
        event = RedisEventBus._deserialize(other_instance_data)
        await bus._dispatch(event)
        await asyncio.sleep(0.05)

        assert any(e.agent_id == "remote-agent" for e in received)
        await bus.stop()


class TestKafkaEventBus:
    @pytest.mark.asyncio
    async def test_start_without_kafka_installed(self):
        """Should start in local-only mode if aiokafka not installed."""
        bus = KafkaEventBus(bootstrap_servers="localhost:9092")
        # Should not raise even if kafka not available
        with patch("builtins.__import__", side_effect=ImportError("aiokafka not installed")):
            await bus.start()
        # Local delivery should still work
        received = []

        async def handler(event: AgentWallEvent):
            received.append(event)

        bus.subscribe_all(handler)
        event = AgentWallEvent(event_type=EventType.AGENT_START, agent_id="test")
        await bus.publish(event)
        await asyncio.sleep(0.1)
        assert len(received) == 1
        await bus.stop()
