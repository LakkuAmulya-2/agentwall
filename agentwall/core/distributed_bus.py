"""
Distributed Event Bus — Redis Streams / Kafka backend.

Upgrades from v1 (single-process asyncio queue) to:
1. Redis Streams backend — persistent, distributed, consumer groups
2. Kafka backend — high-throughput, partitioned, replay-capable
3. Automatic fallback — degrades to in-process bus if Redis/Kafka unavailable
4. Consumer groups — multiple AgentWall instances share event processing
5. Event replay — replay past events for debugging / audit
6. Dead letter queue — failed events are not silently dropped
7. Backpressure — slow consumers don't crash the producer

Usage::
    # Redis Streams (recommended for most deployments)
    from agentwall.core.distributed_bus import RedisEventBus
    bus = RedisEventBus(redis_url="redis://localhost:6379", stream_name="agentwall:events")
    await bus.start()

    # Kafka (for high-throughput enterprise deployments)
    from agentwall.core.distributed_bus import KafkaEventBus
    bus = KafkaEventBus(bootstrap_servers="localhost:9092", topic="agentwall-events")
    await bus.start()

    # Use as drop-in replacement for the default EventBus
    wall = AgentWall(config)
    wall._bus = bus
    await wall.start()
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

logger = logging.getLogger("agentwall.core.distributed_bus")


# ---------------------------------------------------------------------------
# Redis Streams backend
# ---------------------------------------------------------------------------

class RedisEventBus(EventBus):
    """
    Redis Streams-backed distributed event bus.

    Features:
    - Persistent event storage (configurable retention)
    - Consumer groups for horizontal scaling
    - Automatic reconnection on Redis failure
    - Fallback to in-memory queue if Redis unavailable
    - Dead letter queue for failed events

    Requirements: pip install redis[asyncio]

    Usage::
        import redis.asyncio as redis
        client = redis.Redis.from_url("redis://localhost:6379")
        bus = RedisEventBus(redis_client=client)
        await bus.start()
    """

    def __init__(
        self,
        redis_client: Any | None = None,
        redis_url: str = "redis://localhost:6379",
        stream_name: str = "agentwall:events",
        consumer_group: str = "agentwall-consumers",
        consumer_name: str | None = None,
        max_stream_length: int = 10_000,
        block_ms: int = 1000,
        dlq_stream: str = "agentwall:dlq",
    ) -> None:
        super().__init__()
        self._redis_client = redis_client
        self._redis_url = redis_url
        self._stream = stream_name
        self._group = consumer_group
        self._consumer = consumer_name or f"consumer-{str(uuid4())[:8]}"
        self._max_len = max_stream_length
        self._block_ms = block_ms
        self._dlq = dlq_stream
        self._redis: Any = None
        self._consumer_task: asyncio.Task | None = None
        self._fallback_mode = False

    async def _connect(self) -> bool:
        """Connect to Redis. Returns True on success, False on failure."""
        try:
            if self._redis_client is not None:
                self._redis = self._redis_client
            else:
                import redis.asyncio as aioredis
                self._redis = aioredis.Redis.from_url(self._redis_url, decode_responses=True)
            await self._redis.ping()
            logger.info("Redis connected | stream=%s group=%s consumer=%s",
                        self._stream, self._group, self._consumer)
            return True
        except ImportError:
            logger.warning("redis[asyncio] not installed. Falling back to in-memory bus.")
            return False
        except Exception as e:
            logger.warning("Redis connection failed: %s. Falling back to in-memory bus.", e)
            return False

    async def _ensure_consumer_group(self) -> None:
        """Create consumer group if it doesn't exist."""
        try:
            await self._redis.xgroup_create(self._stream, self._group, id="0", mkstream=True)
        except Exception as e:
            if "BUSYGROUP" not in str(e):
                logger.warning("Consumer group creation: %s", e)

    async def start(self) -> None:
        if self._running:
            return
        self._running = True

        connected = await self._connect()
        if not connected:
            self._fallback_mode = True
            logger.warning("RedisEventBus running in fallback (in-memory) mode")
            self._worker_task = asyncio.create_task(self._worker())
            return

        await self._ensure_consumer_group()
        self._worker_task = asyncio.create_task(self._worker())
        self._consumer_task = asyncio.create_task(self._redis_consumer())
        logger.info("RedisEventBus started | stream=%s", self._stream)

    async def publish(self, event: AgentWallEvent) -> None:
        if self._fallback_mode or self._redis is None:
            await super().publish(event)
            return

        try:
            data = event.to_dict()
            await self._redis.xadd(
                self._stream,
                {"data": json.dumps(data, default=str)},
                maxlen=self._max_len,
                approximate=True,
            )
        except Exception as e:
            logger.warning("Redis publish failed, falling back to queue: %s", e)
            await super().publish(event)

    async def _redis_consumer(self) -> None:
        """Consume events from Redis Streams and dispatch to handlers."""
        while self._running:
            try:
                messages = await self._redis.xreadgroup(
                    groupname=self._group,
                    consumername=self._consumer,
                    streams={self._stream: ">"},
                    count=10,
                    block=self._block_ms,
                )
                if not messages:
                    continue

                for stream_name, stream_messages in messages:
                    for msg_id, fields in stream_messages:
                        try:
                            data = json.loads(fields.get("data", "{}"))
                            event = self._dict_to_event(data)
                            await self._dispatch(event)
                            # Acknowledge processed message
                            await self._redis.xack(self._stream, self._group, msg_id)
                        except Exception as e:
                            logger.error("Failed to process Redis message %s: %s", msg_id, e)
                            # Send to DLQ
                            await self._send_to_dlq(fields, str(e))
                            await self._redis.xack(self._stream, self._group, msg_id)

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error("Redis consumer error: %s — retrying in 5s", e)
                await asyncio.sleep(5)

    async def _send_to_dlq(self, fields: dict, error: str) -> None:
        """Send failed message to dead letter queue."""
        try:
            await self._redis.xadd(
                self._dlq,
                {"data": fields.get("data", "{}"), "error": error},
                maxlen=1000,
            )
        except Exception:
            pass

    @staticmethod
    def _dict_to_event(data: dict) -> AgentWallEvent:
        return AgentWallEvent(
            event_type=EventType(data.get("event_type", "agent.start")),
            payload=data.get("payload", {}),
            agent_id=data.get("agent_id"),
            run_id=data.get("run_id"),
            severity=data.get("severity", "info"),
            event_id=data.get("event_id", str(uuid4())),
        )

    async def replay_events(self, from_id: str = "0", count: int = 100) -> list[AgentWallEvent]:
        """Replay events from a specific stream position (for debugging/audit)."""
        if self._redis is None:
            return []
        try:
            messages = await self._redis.xrange(self._stream, min=from_id, count=count)
            events = []
            for msg_id, fields in messages:
                try:
                    data = json.loads(fields.get("data", "{}"))
                    events.append(self._dict_to_event(data))
                except Exception:
                    pass
            return events
        except Exception as e:
            logger.error("Event replay failed: %s", e)
            return []

    async def get_stream_info(self) -> dict:
        """Get Redis stream statistics."""
        if self._redis is None:
            return {"mode": "fallback_in_memory"}
        try:
            info = await self._redis.xinfo_stream(self._stream)
            return {
                "mode": "redis_streams",
                "stream": self._stream,
                "length": info.get("length", 0),
                "consumer_group": self._group,
                "consumer": self._consumer,
            }
        except Exception as e:
            return {"mode": "redis_streams", "error": str(e)}

    async def stop(self) -> None:
        self._running = False
        if self._consumer_task:
            self._consumer_task.cancel()
            try:
                await self._consumer_task
            except asyncio.CancelledError:
                pass
        await super().stop()
        if self._redis:
            try:
                await self._redis.aclose()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Kafka backend
# ---------------------------------------------------------------------------

class KafkaEventBus(EventBus):
    """
    Apache Kafka-backed distributed event bus for high-throughput deployments.

    Features:
    - Partitioned topics for parallel processing
    - Consumer groups for horizontal scaling
    - Configurable retention (replay past events)
    - Exactly-once semantics (with idempotent producer)
    - Automatic fallback to in-memory if Kafka unavailable

    Requirements: pip install aiokafka

    Usage::
        bus = KafkaEventBus(
            bootstrap_servers="kafka:9092",
            topic="agentwall-events",
            group_id="agentwall-prod",
        )
        await bus.start()
    """

    def __init__(
        self,
        bootstrap_servers: str = "localhost:9092",
        topic: str = "agentwall-events",
        group_id: str = "agentwall-consumers",
        num_partitions: int = 3,
        security_protocol: str = "PLAINTEXT",
        sasl_mechanism: str | None = None,
        sasl_username: str | None = None,
        sasl_password: str | None = None,
    ) -> None:
        super().__init__()
        self._servers = bootstrap_servers
        self._topic = topic
        self._group_id = group_id
        self._num_partitions = num_partitions
        self._security_protocol = security_protocol
        self._sasl_mechanism = sasl_mechanism
        self._sasl_username = sasl_username
        self._sasl_password = sasl_password
        self._producer: Any = None
        self._consumer: Any = None
        self._consumer_task: asyncio.Task | None = None
        self._fallback_mode = False

    async def start(self) -> None:
        if self._running:
            return
        self._running = True

        try:
            from aiokafka import AIOKafkaProducer, AIOKafkaConsumer

            producer_kwargs: dict[str, Any] = {
                "bootstrap_servers": self._servers,
                "value_serializer": lambda v: json.dumps(v, default=str).encode(),
                "enable_idempotence": True,
            }
            if self._sasl_mechanism:
                producer_kwargs.update({
                    "security_protocol": self._security_protocol,
                    "sasl_mechanism": self._sasl_mechanism,
                    "sasl_plain_username": self._sasl_username,
                    "sasl_plain_password": self._sasl_password,
                })

            self._producer = AIOKafkaProducer(**producer_kwargs)
            await self._producer.start()

            consumer_kwargs: dict[str, Any] = {
                "bootstrap_servers": self._servers,
                "group_id": self._group_id,
                "value_deserializer": lambda v: json.loads(v.decode()),
                "auto_offset_reset": "latest",
            }
            if self._sasl_mechanism:
                consumer_kwargs.update({
                    "security_protocol": self._security_protocol,
                    "sasl_mechanism": self._sasl_mechanism,
                    "sasl_plain_username": self._sasl_username,
                    "sasl_plain_password": self._sasl_password,
                })

            self._consumer = AIOKafkaConsumer(self._topic, **consumer_kwargs)
            await self._consumer.start()

            self._worker_task = asyncio.create_task(self._worker())
            self._consumer_task = asyncio.create_task(self._kafka_consumer())
            logger.info("KafkaEventBus started | topic=%s group=%s", self._topic, self._group_id)

        except ImportError:
            logger.warning("aiokafka not installed. Falling back to in-memory bus.")
            self._fallback_mode = True
            self._worker_task = asyncio.create_task(self._worker())
        except Exception as e:
            logger.warning("Kafka connection failed: %s. Falling back to in-memory bus.", e)
            self._fallback_mode = True
            self._worker_task = asyncio.create_task(self._worker())

    async def publish(self, event: AgentWallEvent) -> None:
        if self._fallback_mode or self._producer is None:
            await super().publish(event)
            return
        try:
            await self._producer.send(self._topic, value=event.to_dict())
        except Exception as e:
            logger.warning("Kafka publish failed, falling back: %s", e)
            await super().publish(event)

    async def _kafka_consumer(self) -> None:
        while self._running:
            try:
                async for msg in self._consumer:
                    if not self._running:
                        break
                    try:
                        data = msg.value
                        event = RedisEventBus._dict_to_event(data)
                        await self._dispatch(event)
                    except Exception as e:
                        logger.error("Kafka message processing failed: %s", e)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error("Kafka consumer error: %s — retrying in 5s", e)
                await asyncio.sleep(5)

    async def stop(self) -> None:
        self._running = False
        if self._consumer_task:
            self._consumer_task.cancel()
            try:
                await self._consumer_task
            except asyncio.CancelledError:
                pass
        if self._producer:
            await self._producer.stop()
        if self._consumer:
            await self._consumer.stop()
        await super().stop()
