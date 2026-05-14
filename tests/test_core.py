"""Core tests for AgentWall configuration and context management."""
import asyncio
import tempfile
from pathlib import Path

import pytest

from agentwall.core.context import get_current_context
from agentwall.core.interceptor import InterceptorChain, wall_guard
from agentwall.core.config import AgentWallConfig
from agentwall.core.wall import AgentWall
from agentwall.governance.policy_engine import Policy


@pytest.mark.asyncio
async def test_agentwall_guard_resets_context_after_run():
    wall = AgentWall()
    async with wall.guard(agent_id="ctx-test") as ctx:
        assert get_current_context() is not None
        assert ctx.agent_id == "ctx-test"
    assert get_current_context() is None


@pytest.mark.asyncio
async def test_wall_guard_resets_context_for_decorated_function():
    chain = InterceptorChain()

    @wall_guard(chain)
    async def dummy():
        assert get_current_context() is not None
        return "ok"

    result = await dummy()
    assert result == "ok"
    assert get_current_context() is None


def test_agentwall_config_from_file(tmp_path):
    config_path = tmp_path / "agentwall.yaml"
    config_path.write_text(
        """
observability:
  enable_watermark: false
security:
  enable_tool_validation: false
""",
        encoding="utf-8",
    )

    cfg = AgentWallConfig.from_file(str(config_path))
    assert cfg.observability.enable_watermark is False
    assert cfg.security.enable_tool_validation is False


def test_agentwall_config_from_dict_recurses_into_sections():
    cfg = AgentWallConfig.from_dict({
        "security": {
            "enable_tool_validation": False,
            "prompt_injection_threshold": 0.5,
        },
        "observability": {
            "enable_watermark": False,
            "audit_log_path": "./test_audit.jsonl",
        },
    })

    assert cfg.security.enable_tool_validation is False
    assert cfg.security.prompt_injection_threshold == 0.5
    assert cfg.observability.enable_watermark is False
    assert cfg.observability.audit_log_path == "./test_audit.jsonl"


def test_policy_matches_wildcard_and_count_window():
    policy = Policy(
        name="limit_web",
        match={"event_type": "tool.call", "tool_name": "web_*"},
        action="count",
        limit=2,
        window_seconds=60,
    )

    assert policy.matches({"event_type": "tool.call", "tool_name": "web_search"})
    assert policy.matches({"event_type": "tool.call", "tool_name": "web_browser"})
    assert policy.check_rate("run-1") is True
    assert policy.check_rate("run-1") is True
    assert policy.check_rate("run-1") is False
