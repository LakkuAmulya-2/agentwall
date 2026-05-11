"""
Policy-as-code engine.

Policies are defined in YAML and evaluated at runtime against agent actions.
Supports: allow/deny rules, condition expressions, enforcement modes.

Example policy.yaml:
  version: "1"
  policies:
    - name: no_external_http
      description: Agents must not call external URLs
      match:
        event_type: tool.call
        tool_name: http_request
      action: deny
      severity: critical

    - name: pii_in_prompt_deny
      match:
        event_type: security.pii
      action: deny

    - name: rate_limit_web_search
      match:
        event_type: tool.call
        tool_name: web_search
      action: count
      limit: 10
      window_seconds: 60
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from agentwall.core.config import GovernanceConfig
from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.governance.policy")


@dataclass
class Policy:
    name: str
    description: str = ""
    match: dict[str, Any] = field(default_factory=dict)
    action: str = "deny"  # deny | warn | count | allow
    severity: str = "critical"
    limit: int | None = None
    window_seconds: int = 60
    enabled: bool = True
    _counters: dict[str, int] = field(default_factory=dict, repr=False)

    def matches(self, context: dict[str, Any]) -> bool:
        for key, expected in self.match.items():
            actual = context.get(key)
            if actual is None:
                return False
            if isinstance(expected, str) and "*" in expected:
                if not re.fullmatch(expected.replace("*", ".*"), str(actual)):
                    return False
            elif str(actual).lower() != str(expected).lower():
                return False
        return True

    def check_rate(self, run_id: str) -> bool:
        """Return True if within rate limit, False if exceeded."""
        if self.limit is None:
            return True
        count = self._counters.get(run_id, 0) + 1
        self._counters[run_id] = count
        return count <= self.limit


def load_policies(path: str | Path) -> list[Policy]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    policies = []
    for p in data.get("policies", []):
        policies.append(Policy(
            name=p["name"],
            description=p.get("description", ""),
            match=p.get("match", {}),
            action=p.get("action", "deny"),
            severity=p.get("severity", "critical"),
            limit=p.get("limit"),
            window_seconds=p.get("window_seconds", 60),
            enabled=p.get("enabled", True),
        ))
    logger.info("Loaded %d policies from %s", len(policies), path)
    return policies


class PolicyEngineInterceptor(Interceptor):
    name = "policy_engine"
    priority = 40

    def __init__(self, config: GovernanceConfig) -> None:
        self._policies: list[Policy] = []
        self._bus = get_bus()
        self._enable_rate_limit = config.enable_rate_limiting
        self._rate_limit_rpm = config.rate_limit_rpm
        self._run_call_counts: dict[str, int] = {}

        if config.policy_file:
            try:
                self._policies = load_policies(config.policy_file)
            except Exception as e:
                logger.error("Failed to load policy file %s: %s", config.policy_file, e)

    async def before_tool(self, tool_name: str, args: dict, context: RunContext) -> dict:
        ctx = {"event_type": "tool.call", "tool_name": tool_name, "agent_role": context.agent_role}
        await self._evaluate(ctx, context)
        return args

    async def before_llm(self, messages: list[dict], context: RunContext) -> list[dict]:
        # Per-run rate limiting on LLM calls
        if self._enable_rate_limit:
            count = self._run_call_counts.get(context.run_id, 0) + 1
            self._run_call_counts[context.run_id] = count
            if count > self._rate_limit_rpm:
                await self._bus.publish(AgentWallEvent(
                    event_type=EventType.RATE_LIMITED,
                    agent_id=context.agent_id,
                    run_id=context.run_id,
                    severity="critical",
                    payload={"count": count, "limit": self._rate_limit_rpm},
                ))
                raise InterceptorError(
                    f"LLM call rate limit exceeded: {count} calls in this run (limit: {self._rate_limit_rpm})",
                    severity="critical",
                )
        return messages

    async def _evaluate(self, ctx_data: dict, context: RunContext) -> None:
        for policy in self._policies:
            if not policy.enabled or not policy.matches(ctx_data):
                continue

            if policy.action == "deny":
                await self._bus.publish(AgentWallEvent(
                    event_type=EventType.POLICY_VIOLATION,
                    agent_id=context.agent_id,
                    run_id=context.run_id,
                    severity=policy.severity,
                    payload={"policy_name": policy.name, "ctx": ctx_data},
                ))
                raise InterceptorError(
                    f"Policy '{policy.name}' denied this action: {policy.description or ctx_data}",
                    severity=policy.severity,
                    details={"policy": policy.name},
                )

            elif policy.action == "count":
                within = policy.check_rate(context.run_id)
                if not within:
                    await self._bus.publish(AgentWallEvent(
                        event_type=EventType.RATE_LIMITED,
                        agent_id=context.agent_id,
                        run_id=context.run_id,
                        severity=policy.severity,
                        payload={"policy_name": policy.name, "limit": policy.limit},
                    ))
                    raise InterceptorError(
                        f"Policy '{policy.name}' rate limit reached: {policy.limit}",
                        severity=policy.severity,
                    )

            elif policy.action == "warn":
                await self._bus.publish(AgentWallEvent(
                    event_type=EventType.POLICY_VIOLATION,
                    agent_id=context.agent_id,
                    run_id=context.run_id,
                    severity="warning",
                    payload={"policy_name": policy.name, "action": "warn", "ctx": ctx_data},
                ))
                logger.warning("Policy warning: %s | ctx=%s", policy.name, ctx_data)
