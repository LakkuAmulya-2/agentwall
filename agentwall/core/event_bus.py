"""Internal async event bus — decouples modules without coupling imports."""
from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

logger = logging.getLogger("agentwall.event_bus")


class EventType(str, Enum):
    # Lifecycle
    AGENT_START = "agent.start"
    AGENT_END = "agent.end"
    STEP_START = "step.start"
    STEP_END = "step.end"

    # Tool
    TOOL_CALL = "tool.call"
    TOOL_RESULT = "tool.result"
    TOOL_BLOCKED = "tool.blocked"

    # LLM
    LLM_REQUEST = "llm.request"
    LLM_RESPONSE = "llm.response"

    # Security
    THREAT_DETECTED = "security.threat"
    PII_DETECTED = "security.pii"
    ANOMALY_DETECTED = "security.anomaly"

    # Reliability
    LOOP_DETECTED = "reliability.loop"
    TIMEOUT = "reliability.timeout"
    BUDGET_EXCEEDED = "reliability.budget_exceeded"
    RETRY_STORM = "reliability.retry_storm"

    # Governance
    POLICY_VIOLATION = "governance.policy_violation"
    RATE_LIMITED = "governance.rate_limited"
    ACCESS_DENIED = "governance.access_denied"

    # Compliance
    COMPLIANCE_FLAG = "compliance.flag"
    HITL_REQUEST = "safety.hitl_request"
    KILL_SWITCH = "reliability.kill_switch"


@dataclass
class AgentWallEvent:
    event_type: EventType
    payload: dict[str, Any] = field(default_factory=dict)
    agent_id: str | None = None
    run_id: str | None = None
    severity: str = "info"  # info | warning | critical
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    event_id: str = field(default_factory=lambda: str(uuid4()))

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event_type": self.event_type.value,
            "agent_id": self.agent_id,
            "run_id": self.run_id,
            "severity": self.severity,
            "timestamp": self.timestamp.isoformat(),
            "payload": self.payload,
        }


Handler = Callable[[AgentWallEvent], Coroutine[Any, Any, None]]


class EventBus:
    def __init__(self) -> None:
        self._handlers: dict[str, list[Handler]] = defaultdict(list)
        self._wildcard: list[Handler] = []
        self._queue: asyncio.Queue[AgentWallEvent] = asyncio.Queue()
        self._running = False
        self._worker_task: asyncio.Task | None = None
        self._critical_handlers: set[Handler] = set()  # Handlers that must succeed (e.g., audit log)

    def subscribe(self, event_type: EventType | str, handler: Handler) -> None:
        key = event_type.value if isinstance(event_type, EventType) else event_type
        self._handlers[key].append(handler)

    def subscribe_all(self, handler: Handler) -> None:
        self._wildcard.append(handler)

    def mark_critical(self, handler: Handler) -> None:
        """Mark handler as critical — failures will be logged at error level and may propagate."""
        self._critical_handlers.add(handler)

    async def publish(self, event: AgentWallEvent) -> None:
        await self._queue.put(event)

    def publish_sync(self, event: AgentWallEvent) -> None:
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self.publish(event))
        except RuntimeError:
            asyncio.run(self.publish(event))

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._worker_task = asyncio.create_task(self._worker())

    async def stop(self) -> None:
        """Gracefully stop: process remaining events, then cancel worker."""
        self._running = False

        # Drain remaining events in queue before stopping
        try:
            while not self._queue.empty():
                try:
                    event = self._queue.get_nowait()
                    await self._dispatch(event)
                except asyncio.QueueEmpty:
                    break
                except Exception as e:
                    logger.error("Error processing final queue event during shutdown: %s", e)

            # Wait a bit for any in-flight operations
            await asyncio.sleep(0.1)
        except Exception as e:
            logger.warning("Error draining queue on shutdown: %s", e)

        # Cancel worker task
        if self._worker_task:
            self._worker_task.cancel()
            try:
                await self._worker_task
            except asyncio.CancelledError:
                pass

    async def _worker(self) -> None:
        try:
            while self._running:
                try:
                    event = await asyncio.wait_for(self._queue.get(), timeout=1.0)
                    await self._dispatch(event)
                    self._queue.task_done()
                except asyncio.TimeoutError:
                    continue
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    logger.error("EventBus dispatch error: %s", e)
        finally:
            # Ensure any remaining events are flushed when the worker stops.
            while not self._queue.empty():
                try:
                    event = self._queue.get_nowait()
                except asyncio.QueueEmpty:
                    break
                try:
                    await self._dispatch(event)
                except Exception as e:
                    logger.error("Error flushing event during worker shutdown: %s", e)

    async def _dispatch(self, event: AgentWallEvent) -> None:
        handlers = self._handlers.get(event.event_type.value, []) + self._wildcard
        for handler in handlers:
            try:
                await handler(event)
            except Exception as e:
                handler_name = getattr(handler, '__name__', repr(handler))
                is_critical = handler in self._critical_handlers

                if is_critical:
                    logger.critical(
                        "Critical handler %s failed for %s: %s (event: %s)",
                        handler_name, event.event_type, e, event.event_id
                    )
                else:
                    logger.error(
                        "Handler %s failed for %s: %s (event: %s)",
                        handler_name, event.event_type, e, event.event_id
                    )


# Module-level singleton
_bus: EventBus | None = None


def get_bus() -> EventBus:
    global _bus
    if _bus is None:
        _bus = EventBus()
    return _bus


def reset_bus() -> None:
    global _bus
    _bus = None
