"""
Redis-backed distributed event bus for AgentWall.

Enables multi-instance deployments where events from all AgentWall
instances are aggregated into a single stream — critical for:
- Kubernetes horizontal scaling (multiple pods)
- Multi-region deployments
- Centralized audit log aggregation

Usage::
    import redis.asyncio as redis
    from agentwall.core.event_bus_redis import RedisEventBus

    client = redis.Redis(host="redis", port=6379)
    bus = RedisEventBus(client, channel="agentwall:events")
    await bus.start()

    # Use as drop-in replacement for the default EventBus
    from agentwall.core import event_bus
    event_bus._bus = bus

Requires: pip install agentwall[redis]
"""
from __future__ import annotations

import asyncio
import json
import logging
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Callable, Coroutine
from uuid import uuid4

from agentwall.core.event_bus import AgentWallEvent, EventBus, EventType, Handler

logger = logging.getLogger("agentwall.event_bus.redis")


class RedisEventBus(EventBus):
    """
    Redis Pub/Sub backed event bus.

    Publishes events to a Redis channel so all AgentWall instances
    in a cluster receive every event. Falls back to in-process delivery
    if Redis is unavailable (graceful degradation).

    Architecture:
    - publish() → Redis PUBLISH + local queue (dual delivery)
    - subscribe() → local handlers (fast path)
    - Redis subscriber task → receives events from other instances
    """

    def __init__(
        self,
        redis_client: Any,
        channel: str = "agentwall:events",
        instance_id: str | None = None,
        fallback_on_error: bool = True,
    ) -> None:
        super().__init__()
        self._redis = redis_client
        self._channel = channel
        self._instance_id = instance_id or str(uuid4())[:8]
        self._fallback = fallback_on_error
        self._pubsub_task: asyncio.Task | None = None
        self._redis_available = True

    async def start(self) -> None:
        await super().start()
        self._pubsub_task = asyncio.create_task(self._redis_subscriber())
        logger.info(
            "RedisEventBus started | channel=%s instance=%s",
            self._channel, self._instance_id,
        )

    async def stop(self) -> None:
        if self._pubsub_task:
            self._pubsub_task.cancel()
            try:
                await self._pubsub_task
            except asyncio.CancelledError:
                pass
        await super().stop()

    async def publish(self, event: AgentWallEvent) -> None:
        # Always deliver locally (fast path)
        await super().publish(event)

        # Also publish to Redis for cross-instance delivery
        if self._redis_available:
            try:
                payload = json.dumps({
                    **event.to_dict(),
                    "_source_instance": self._instance_id,
                }, default=str)
                await self._redis.publish(self._channel, payload)
            except Exception as e:
                if self._fallback:
                    logger.warning("Redis publish failed (falling back to local): %s", e)
                    self._redis_available = False
                else:
                    raise

    async def _redis_subscriber(self) -> None:
        """
        Subscribe to Redis channel and dispatch events from other instances.
        Events from THIS instance are skipped (already delivered locally).
        """
        while self._running:
            try:
                pubsub = self._redis.pubsub()
                await pubsub.subscribe(self._channel)
                self._redis_available = True
                logger.debug("Redis subscriber connected | channel=%s", self._channel)

                listen_iterable = pubsub.listen()
                if asyncio.iscoroutine(listen_iterable):
                    listen_iterable = await listen_iterable

                async for message in listen_iterable:
                    if not self._running:
                        break
                    if message["type"] != "message":
                        continue
                    try:
                        data = json.loads(message["data"])
                        # Skip events from this instance (already delivered locally)
                        if data.get("_source_instance") == self._instance_id:
                            continue
                        # Reconstruct and dispatch event
                        event = self._deserialize(data)
                        await self._dispatch(event)
                    except Exception as e:
                        logger.debug("Redis message parse error: %s", e)

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.warning("Redis subscriber error: %s — retrying in 5s", e)
                self._redis_available = False
                await asyncio.sleep(5)

    @staticmethod
    def _deserialize(data: dict) -> AgentWallEvent:
        """Reconstruct an AgentWallEvent from a Redis message dict."""
        try:
            event_type = EventType(data["event_type"])
        except ValueError:
            event_type = EventType.ANOMALY_DETECTED

        return AgentWallEvent(
            event_type=event_type,
            payload=data.get("payload", {}),
            agent_id=data.get("agent_id"),
            run_id=data.get("run_id"),
            severity=data.get("severity", "info"),
            event_id=data.get("event_id", str(uuid4())),
        )

    def is_redis_healthy(self) -> bool:
        return self._redis_available


class KafkaEventBus(EventBus):
    """
    Apache Kafka backed event bus for high-throughput deployments.

    Suitable for:
    - >10,000 events/second
    - Long-term event retention (days/weeks)
    - Event replay and audit
    - Stream processing (Flink, Spark)

    Requires: pip install agentwall[kafka]

    Usage::
        from aiokafka import AIOKafkaProducer, AIOKafkaConsumer
        from agentwall.core.event_bus_redis import KafkaEventBus

        bus = KafkaEventBus(
            bootstrap_servers="kafka:9092",
            topic="agentwall-events",
            group_id="agentwall-consumer-group",
        )
        await bus.start()
    """

    def __init__(
        self,
        bootstrap_servers: str = "localhost:9092",
        topic: str = "agentwall-events",
        group_id: str = "agentwall",
        instance_id: str | None = None,
    ) -> None:
        super().__init__()
        self._bootstrap_servers = bootstrap_servers
        self._topic = topic
        self._group_id = group_id
        self._instance_id = instance_id or str(uuid4())[:8]
        self._producer: Any = None
        self._consumer_task: asyncio.Task | None = None

    async def start(self) -> None:
        await super().start()
        try:
            from aiokafka import AIOKafkaProducer, AIOKafkaConsumer
            self._producer = AIOKafkaProducer(
                bootstrap_servers=self._bootstrap_servers,
                value_serializer=lambda v: json.dumps(v, default=str).encode(),
            )
            await self._producer.start()
            self._consumer_task = asyncio.create_task(self._kafka_consumer())
            logger.info(
                "KafkaEventBus started | topic=%s servers=%s",
                self._topic, self._bootstrap_servers,
            )
        except ImportError:
            logger.warning("aiokafka not installed — KafkaEventBus running in local-only mode")
        except Exception as e:
            logger.warning("Kafka connection failed: %s — running in local-only mode", e)

    async def stop(self) -> None:
        if self._consumer_task:
            self._consumer_task.cancel()
            try:
                await self._consumer_task
            except asyncio.CancelledError:
                pass
        if self._producer:
            try:
                await self._producer.stop()
            except Exception:
                pass
        await super().stop()

    async def publish(self, event: AgentWallEvent) -> None:
        # Local delivery (always)
        await super().publish(event)

        # Kafka delivery (best-effort)
        if self._producer:
            try:
                payload = {
                    **event.to_dict(),
                    "_source_instance": self._instance_id,
                }
                await self._producer.send(self._topic, value=payload)
            except Exception as e:
                logger.debug("Kafka publish failed: %s", e)

    async def _kafka_consumer(self) -> None:
        try:
            from aiokafka import AIOKafkaConsumer
            consumer = AIOKafkaConsumer(
                self._topic,
                bootstrap_servers=self._bootstrap_servers,
                group_id=self._group_id,
                value_deserializer=lambda v: json.loads(v.decode()),
                auto_offset_reset="latest",
            )
            await consumer.start()
            try:
                async for msg in consumer:
                    if not self._running:
                        break
                    data = msg.value
                    if data.get("_source_instance") == self._instance_id:
                        continue
                    try:
                        event = RedisEventBus._deserialize(data)
                        await self._dispatch(event)
                    except Exception as e:
                        logger.debug("Kafka message parse error: %s", e)
            finally:
                await consumer.stop()
        except asyncio.CancelledError:
            pass
        except Exception as e:
            logger.warning("Kafka consumer error: %s", e)
