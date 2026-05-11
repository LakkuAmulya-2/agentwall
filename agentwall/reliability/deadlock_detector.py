"""
Multi-Agent Deadlock Detector.

Research: Teams building multi-agent systems must ensure systems don't
deadlock when one agent is waiting for another. (AWS / Microsoft 2026)

Deadlock patterns in agentic systems:
1. Agent A waits for Agent B's output; Agent B waits for Agent A → circular wait
2. Agent waits for a tool that never responds (tool deadlock)
3. Agent waits for human approval that never arrives (HITL deadlock)
4. Two agents consuming the same resource (write-lock contention)

Detection: timeout-based + dependency-graph cycle detection.
Resolution: timeout → escalate → cancel one participant.
"""
from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any

from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus

logger = logging.getLogger("agentwall.reliability.deadlock")


@dataclass
class WaitRecord:
    waiter_id: str           # agent waiting
    waiting_for: str         # what it's waiting for (agent_id, tool_name, resource)
    started_at: float = field(default_factory=time.monotonic)
    timeout_seconds: float = 30.0

    def elapsed(self) -> float:
        return time.monotonic() - self.started_at

    def is_timed_out(self) -> bool:
        return self.elapsed() > self.timeout_seconds


class DeadlockDetector:
    """
    Tracks inter-agent wait relationships and detects cycles.

    Usage::
        detector = DeadlockDetector()

        # When agent A starts waiting for agent B:
        detector.register_wait("agent-A", waiting_for="agent-B", timeout=30)

        # When agent A's wait resolves:
        detector.clear_wait("agent-A")

        # Periodically check:
        deadlocks = await detector.check()
    """

    def __init__(self, check_interval: float = 5.0) -> None:
        self._waits: dict[str, WaitRecord] = {}
        self._interval = check_interval
        self._monitor_task: asyncio.Task | None = None
        self._bus = get_bus()

    def register_wait(
        self,
        waiter_id: str,
        waiting_for: str,
        timeout_seconds: float = 30.0,
    ) -> None:
        self._waits[waiter_id] = WaitRecord(
            waiter_id=waiter_id,
            waiting_for=waiting_for,
            timeout_seconds=timeout_seconds,
        )
        logger.debug("Wait registered | %s → %s", waiter_id, waiting_for)

    def clear_wait(self, waiter_id: str) -> None:
        self._waits.pop(waiter_id, None)

    def _find_cycles(self) -> list[list[str]]:
        """DFS cycle detection in the wait-for graph."""
        cycles = []
        visited: set[str] = set()
        path: list[str] = []

        def dfs(node: str) -> bool:
            if node in path:
                cycle_start = path.index(node)
                cycles.append(path[cycle_start:] + [node])
                return True
            if node in visited:
                return False
            visited.add(node)
            path.append(node)
            wait = self._waits.get(node)
            if wait:
                dfs(wait.waiting_for)
            path.pop()
            return False

        for agent_id in list(self._waits.keys()):
            if agent_id not in visited:
                dfs(agent_id)

        return cycles

    async def check(self) -> list[dict]:
        """Check for deadlocks and timeouts. Returns list of detected issues."""
        issues = []

        # 1. Timeout checks
        for waiter_id, record in list(self._waits.items()):
            if record.is_timed_out():
                issue = {
                    "type": "timeout",
                    "waiter": waiter_id,
                    "waiting_for": record.waiting_for,
                    "elapsed": record.elapsed(),
                    "timeout": record.timeout_seconds,
                }
                issues.append(issue)
                await self._bus.publish(AgentWallEvent(
                    event_type=EventType.ANOMALY_DETECTED,
                    severity="critical",
                    payload={"threat": "wait_timeout", **issue},
                ))
                logger.warning("Wait timeout | %s waiting for %s (%.1fs)", waiter_id, record.waiting_for, record.elapsed())

        # 2. Cycle detection
        cycles = self._find_cycles()
        for cycle in cycles:
            issue = {"type": "circular_deadlock", "cycle": cycle}
            issues.append(issue)
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.LOOP_DETECTED,
                severity="critical",
                payload={"threat": "agent_deadlock", "cycle": cycle},
            ))
            logger.error("DEADLOCK detected | cycle=%s", " → ".join(cycle))

        return issues

    async def start_monitor(self) -> None:
        async def _loop():
            while True:
                await asyncio.sleep(self._interval)
                await self.check()
        self._monitor_task = asyncio.create_task(_loop())

    async def stop_monitor(self) -> None:
        if self._monitor_task:
            self._monitor_task.cancel()
