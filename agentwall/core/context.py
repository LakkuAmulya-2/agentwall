"""Run context — thread/async-safe state carrier for a single agent execution.

This module provides thread-safe and async-safe context management for agent runs.
All mutable state is protected by locks to prevent race conditions in concurrent scenarios.
"""
from __future__ import annotations

import asyncio
import contextvars
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

_current_ctx: contextvars.ContextVar["RunContext | None"] = contextvars.ContextVar(
    "agentwall_run_ctx", default=None
)


@dataclass
class RunContext:
    """
    Execution context for a single agent run.

    Provides isolated state tracking with thread-safe mutations via asyncio.Lock.
    All mutations to mutable fields (threats, tool_calls, etc.) are protected.
    """
    run_id: str = field(default_factory=lambda: str(uuid4()))
    agent_id: str = "default"
    agent_role: str = "standard"
    start_time: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    # Reliability counters
    iteration_count: int = 0
    total_tokens_used: int = 0
    total_cost_usd: float = 0.0
    retry_counts: dict[str, int] = field(default_factory=dict)

    # Loop detection: (hash, content_sample) tuples of recent step inputs
    step_hashes: list[Any] = field(default_factory=list)

    # Tool call history for this run
    tool_calls: list[dict[str, Any]] = field(default_factory=list)

    # Security findings
    threats: list[dict[str, Any]] = field(default_factory=list)
    policy_violations: int = 0
    tainted: bool = False
    taint_sources: list[str] = field(default_factory=list)
    killed: bool = False
    kill_reason: str | None = None

    # Agent identity (JWT-based authentication)
    agent_token: str | None = None
    agent_identity: dict[str, Any] = field(default_factory=dict)  # Decoded token payload
    agent_permissions: list[str] = field(default_factory=list)

    # Arbitrary metadata
    metadata: dict[str, Any] = field(default_factory=dict)

    # Thread-safety: Lazily-bound lock so it attaches to the *current* running
    # event loop rather than the loop active at dataclass construction time.
    # asyncio.Lock binds to the running loop on first await — creating it
    # eagerly via default_factory can attach it to the wrong loop in
    # multi-loop test runners. Lazy construction also avoids the
    # DeprecationWarning issued by Python 3.10+ when constructing primitives
    # outside a running loop.
    _lock: asyncio.Lock | None = field(default=None, init=False, repr=False, compare=False)

    def _get_lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    async def mark_tainted(self, reason: str) -> None:
        """Mark this run as tainted with thread-safe locking."""
        async with self._get_lock():
            if not self.tainted:
                self.tainted = True
            if reason not in self.taint_sources:
                self.taint_sources.append(reason)

    async def request_kill(self, reason: str | None = None) -> None:
        """Request immediate termination with thread-safe locking."""
        async with self._get_lock():
            self.killed = True
            self.kill_reason = reason

    def request_kill_sync(self, reason: str | None = None) -> None:
        """Synchronous kill request — for callers outside async context
        (e.g. dashboard signal handlers).  Writes are idempotent so the
        lack of lock is safe; the worst case is two threads both winning
        the same kill with the same outcome.
        """
        self.killed = True
        self.kill_reason = reason

    def elapsed_seconds(self) -> float:
        """Get elapsed time since run started."""
        return (datetime.now(timezone.utc) - self.start_time).total_seconds()

    async def record_tool_call(self, tool_name: str, args: dict[str, Any]) -> None:
        """Record a tool call with thread-safe locking."""
        async with self._get_lock():
            self.tool_calls.append({
                "tool": tool_name,
                "args": args,
                "ts": datetime.now(timezone.utc).isoformat(),
            })

    async def record_threat(self, threat_type: str, details: dict[str, Any]) -> None:
        """Record a security threat with thread-safe locking."""
        async with self._get_lock():
            self.threats.append({
                "type": threat_type,
                "details": details,
                "ts": datetime.now(timezone.utc).isoformat(),
            })


def set_current_context(ctx: RunContext) -> contextvars.Token:
    return _current_ctx.set(ctx)


def reset_current_context(token: contextvars.Token) -> None:
    _current_ctx.reset(token)


def get_current_context() -> RunContext | None:
    return _current_ctx.get()


def require_context() -> RunContext:
    ctx = _current_ctx.get()
    if ctx is None:
        raise RuntimeError("No AgentWall RunContext active. Did you wrap your agent with AgentWall?")
    return ctx
