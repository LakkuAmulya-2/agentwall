"""
Tests for the distributed event bus (Redis Streams + Kafka backends).
Tests use fallback mode (no actual Redis/Kafka required).
"""
from __future__ import annotations

import asyncio
import pytest

from agentwall.core.distributed_bus import RedisEventBus, KafkaEventBus
from agentwall.core.event_bus import AgentWallEvent, EventType, reset_bus


@pytest.fixture(autouse=True)
def fresh_bus():
    reset_bus()
    yield
    reset_bus()


class TestRedisEventBusFallback:
    """Tests that verify fallback behavior when Redis is not available."""

    @pytest.mark.asyncio
    async def test_starts_in_fallback_mode_without_redis(self):
        bus = RedisEventBus(redis_url="redis://nonexistent:9999")
        await bus.start()
        assert bus._fallback_mode is True
        await bus.stop()

    @pytest.mark.asyncio
    async def test_publish_works_in_fallback_mode(self):
        bus = RedisEventBus(redis_url="redis://nonexistent:9999")
        await bus.start()

        received = []
        bus.subscribe_all(lambda e: received.append(e) or asyncio.coroutine(lambda: None)())

        async def capture(event):
            received.append(event)

        bus.subscribe_all(capture)

        event = AgentWallEvent(
            event_type=EventType.AGENT_START,
            agent_id="test-agent",
        )
        await bus.publish(event)
        await asyncio.sleep(0.2)
        assert len(received) > 0

        await bus.stop()

    @pytest.mark.asyncio
    async def test_subscribe_and_receive_in_fallback(self):
        bus = RedisEventBus(redis_url="redis://nonexistent:9999")
        await bus.start()

        received = []

        async def handler(event):
            received.append(event)

        bus.subscribe(EventType.THREAT_DETECTED, handler)

        await bus.publish(AgentWallEvent(
            event_type=EventType.THREAT_DETECTED,
            agent_id="test",
            payload={"threat": "injection"},
        ))
        await asyncio.sleep(0.2)
        assert len(received) == 1
        assert received[0].payload["threat"] == "injection"

        await bus.stop()

    @pytest.mark.asyncio
    async def test_stop_cleans_up(self):
        bus = RedisEventBus(redis_url="redis://nonexistent:9999")
        await bus.start()
        await bus.stop()
        assert bus._running is False

    @pytest.mark.asyncio
    async def test_replay_events_returns_empty_without_redis(self):
        bus = RedisEventBus(redis_url="redis://nonexistent:9999")
        await bus.start()
        events = await bus.replay_events()
        assert events == []
        await bus.stop()

    @pytest.mark.asyncio
    async def test_get_stream_info_fallback(self):
        bus = RedisEventBus(redis_url="redis://nonexistent:9999")
        await bus.start()
        info = await bus.get_stream_info()
        assert "mode" in info
        await bus.stop()

    @pytest.mark.asyncio
    async def test_multiple_subscribers_all_receive(self):
        bus = RedisEventBus(redis_url="redis://nonexistent:9999")
        await bus.start()

        received_1 = []
        received_2 = []

        async def handler1(event):
            received_1.append(event)

        async def handler2(event):
            received_2.append(event)

        bus.subscribe_all(handler1)
        bus.subscribe_all(handler2)

        await bus.publish(AgentWallEvent(event_type=EventType.AGENT_START))
        await asyncio.sleep(0.2)

        assert len(received_1) == 1
        assert len(received_2) == 1

        await bus.stop()


class TestKafkaEventBusFallback:
    """Tests that verify fallback behavior when Kafka is not available."""

    @pytest.mark.asyncio
    async def test_starts_in_fallback_mode_without_kafka(self):
        bus = KafkaEventBus(bootstrap_servers="nonexistent:9999")
        await bus.start()
        assert bus._fallback_mode is True
        await bus.stop()

    @pytest.mark.asyncio
    async def test_publish_works_in_fallback_mode(self):
        bus = KafkaEventBus(bootstrap_servers="nonexistent:9999")
        await bus.start()

        received = []

        async def capture(event):
            received.append(event)

        bus.subscribe_all(capture)

        await bus.publish(AgentWallEvent(
            event_type=EventType.AGENT_START,
            agent_id="kafka-test",
        ))
        await asyncio.sleep(0.2)
        assert len(received) > 0

        await bus.stop()

    @pytest.mark.asyncio
    async def test_stop_cleans_up(self):
        bus = KafkaEventBus(bootstrap_servers="nonexistent:9999")
        await bus.start()
        await bus.stop()
        assert bus._running is False


class TestDistributedBusConfiguration:
    def test_redis_bus_default_config(self):
        bus = RedisEventBus()
        assert bus._stream == "agentwall:events"
        assert bus._group == "agentwall-consumers"
        assert bus._max_len == 10_000

    def test_redis_bus_custom_config(self):
        bus = RedisEventBus(
            stream_name="custom:stream",
            consumer_group="custom-group",
            max_stream_length=5000,
        )
        assert bus._stream == "custom:stream"
        assert bus._group == "custom-group"
        assert bus._max_len == 5000

    def test_kafka_bus_default_config(self):
        bus = KafkaEventBus()
        assert bus._topic == "agentwall-events"
        assert bus._group_id == "agentwall-consumers"

    def test_kafka_bus_custom_config(self):
        bus = KafkaEventBus(
            bootstrap_servers="kafka:9092",
            topic="custom-topic",
            group_id="custom-group",
        )
        assert bus._servers == "kafka:9092"
        assert bus._topic == "custom-topic"
        assert bus._group_id == "custom-group"
