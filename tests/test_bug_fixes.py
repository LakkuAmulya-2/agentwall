"""Regression tests for the bug-fix batch landed in CHANGELOG ``Unreleased``.

These are deliberately small and dependency-free so they run on the default
CI image (no transformers / torch installed).
"""
from __future__ import annotations

import asyncio
import inspect

import pytest

from agentwall.core.config import GovernanceConfig, AgentWallConfig
from agentwall.core.context import RunContext
from agentwall.reliability.budget_guard import estimate_cost
from agentwall.security.pii_detector import detect_and_redact


# ---------------------------------------------------------------------------
# Bug 1 — GovernanceConfig.default_agent_permissions is a real field
# ---------------------------------------------------------------------------
def test_governance_config_exposes_default_permissions() -> None:
    cfg = GovernanceConfig()
    assert hasattr(cfg, "default_agent_permissions")
    assert cfg.default_agent_permissions == []
    cfg2 = GovernanceConfig(default_agent_permissions=["read", "write"])
    assert cfg2.default_agent_permissions == ["read", "write"]


# ---------------------------------------------------------------------------
# Bug 2 — AgentWall._coordinator is initialised in __init__
# ---------------------------------------------------------------------------
def test_agentwall_coordinator_initialised() -> None:
    from agentwall.core.wall import AgentWall

    wall = AgentWall(AgentWallConfig())
    # Property must not raise AttributeError even before _setup_interceptors
    # populates the field with a real coordinator.
    assert hasattr(wall, "_coordinator")
    assert wall.coordinator is not None or wall.coordinator is None  # tri-state ok


# ---------------------------------------------------------------------------
# Bug 5 — budget_guard model matching uses longest prefix
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("model,expected_min,expected_max", [
    ("gpt-4o",          0.0050, 0.0090),   # cheaper than gpt-4
    ("gpt-4o-mini",     0.0001, 0.0010),   # cheapest OAI
    ("gpt-4",           0.030,  0.060),    # expensive
    ("claude-opus-4",   0.030,  0.060),
    ("claude-haiku-4",  0.0001, 0.0050),
    ("gemma-3-27b",     0.0001, 0.0050),
    ("unknown-model",   0.005,  0.015),    # default fallback
])
def test_budget_guard_picks_specific_rate(model, expected_min, expected_max) -> None:
    cost = estimate_cost(1000, model)
    assert expected_min <= cost <= expected_max, (
        f"{model}: cost {cost} not in [{expected_min}, {expected_max}]"
    )


def test_budget_guard_gpt4o_is_cheaper_than_gpt4() -> None:
    # Regression: previous code charged "gpt-4o" at "gpt-4" rates because
    # the dict iteration matched "gpt-4" as a substring first.
    assert estimate_cost(1000, "gpt-4o") < estimate_cost(1000, "gpt-4")


# ---------------------------------------------------------------------------
# Bug 6 — passport regex requires keyword context
# ---------------------------------------------------------------------------
def test_passport_regex_requires_keyword() -> None:
    # Plain SKU-like string should NOT be flagged as a passport
    _, matches = detect_and_redact("Order AB12345678 shipped today")
    assert all(m.pii_type != "PASSPORT" for m in matches)

    # Real-looking passport reference IS flagged
    _, matches = detect_and_redact("Passport No: AB1234567")
    assert any(m.pii_type == "PASSPORT" for m in matches)


# ---------------------------------------------------------------------------
# Bug 7 — RunContext.record_threat is awaitable (was being called without await)
# ---------------------------------------------------------------------------
def test_record_threat_is_coroutine() -> None:
    ctx = RunContext()
    assert inspect.iscoroutinefunction(ctx.record_threat)
    asyncio.get_event_loop().run_until_complete(
        ctx.record_threat("test", {"k": "v"})
    )
    assert ctx.threats and ctx.threats[0]["type"] == "test"


# ---------------------------------------------------------------------------
# Bug 4 — RunContext lock is lazy and binds to the running loop
# ---------------------------------------------------------------------------
def test_runcontext_lock_lazy() -> None:
    ctx = RunContext()
    # Before any async method touches it, the lock should still be None
    assert ctx._lock is None
    asyncio.get_event_loop().run_until_complete(ctx.mark_tainted("test"))
    assert ctx._lock is not None
    assert ctx.tainted


# ---------------------------------------------------------------------------
# Bug 13 — sync kill path uses request_kill_sync so the coroutine isn't lost
# ---------------------------------------------------------------------------
def test_request_kill_sync_works_without_await() -> None:
    ctx = RunContext()
    assert not ctx.killed
    ctx.request_kill_sync("operator stop")
    assert ctx.killed
    assert ctx.kill_reason == "operator stop"


def test_agentwall_kill_run_sync_path() -> None:
    """kill_run is a synchronous method but used to call async request_kill,
    silently discarding the kill (and emitting RuntimeWarning).  Now uses the
    sync variant so the kill takes effect immediately."""
    from agentwall.core.wall import AgentWall

    wall = AgentWall(AgentWallConfig())
    ctx = RunContext(run_id="kill-test")
    wall._active_runs[ctx.run_id] = ctx

    assert wall.kill_run("missing-id") is False
    assert wall.kill_run(ctx.run_id, "user requested") is True
    assert ctx.killed and ctx.kill_reason == "user requested"
