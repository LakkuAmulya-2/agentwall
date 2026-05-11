"""Run context — thread/async-safe state carrier for a single agent execution."""
from __future__ import annotations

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
    run_id: str = field(default_factory=lambda: str(uuid4()))
    agent_id: str = "default"
    agent_role: str = "standard"
    start_time: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    # Reliability counters
    iteration_count: int = 0
    total_tokens_used: int = 0
    total_cost_usd: float = 0.0
    retry_counts: dict[str, int] = field(default_factory=dict)

    # Loop detection: hashes of recent step inputs
    step_hashes: list[str] = field(default_factory=list)

    # Tool call history for this run
    tool_calls: list[dict[str, Any]] = field(default_factory=list)

    # Security findings
    threats: list[dict[str, Any]] = field(default_factory=list)

    # Arbitrary metadata
    metadata: dict[str, Any] = field(default_factory=dict)

    def elapsed_seconds(self) -> float:
        return (datetime.now(timezone.utc) - self.start_time).total_seconds()

    def record_tool_call(self, tool_name: str, args: dict[str, Any]) -> None:
        self.tool_calls.append({
            "tool": tool_name,
            "args": args,
            "ts": datetime.now(timezone.utc).isoformat(),
        })

    def record_threat(self, threat_type: str, details: dict[str, Any]) -> None:
        self.threats.append({"type": threat_type, "details": details})


def set_current_context(ctx: RunContext) -> contextvars.Token:
    return _current_ctx.set(ctx)


def get_current_context() -> RunContext | None:
    return _current_ctx.get()


def require_context() -> RunContext:
    ctx = _current_ctx.get()
    if ctx is None:
        raise RuntimeError("No AgentWall RunContext active. Did you wrap your agent with AgentWall?")
    return ctx
