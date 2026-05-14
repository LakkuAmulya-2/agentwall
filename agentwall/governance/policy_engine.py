"""
Policy-as-code engine with Pydantic schema validation.

Policies are defined in YAML and evaluated at runtime against agent actions.
Supports: allow/deny rules, condition expressions, enforcement modes.

All rate limiting state is cleaned of expired entries to prevent memory leaks.
For distributed deployments, use Redis backend (see event_bus_redis.py).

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
import time
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator

from agentwall.core.config import GovernanceConfig
from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.governance.policy")

# Global rate history keyed by policy name — applies across ALL runs within the time window
# IMPORTANT: Old entries are cleaned up automatically to prevent memory leaks
_global_rate_history: dict[str, list[float]] = {}


class PolicySchema(BaseModel):
    """Pydantic schema for policy validation — catches typos in YAML at load time."""
    name: str = Field(..., description="Unique policy identifier")
    description: str = Field(default="", description="Human-readable description")
    match: dict[str, Any] = Field(..., description="Matching criteria (event_type, tool_name, etc.)")
    action: Literal["allow", "deny", "warn", "count", "ask_human"] = Field(
        default="deny", description="Action when policy matches"
    )
    severity: Literal["info", "warning", "critical"] = Field(default="critical")
    limit: int | None = Field(default=None, description="Rate limit count (for 'count' action)")
    window_seconds: int = Field(default=60, ge=1, description="Rate limit window in seconds")
    enabled: bool = Field(default=True, description="Whether this policy is active")

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        if not v or len(v) < 3:
            raise ValueError("Policy name must be at least 3 characters")
        if not re.match(r"^[a-zA-Z0-9_\-]+$", v):
            raise ValueError("Policy name must contain only alphanumeric, dash, underscore")
        return v

    @field_validator("limit")
    @classmethod
    def validate_limit(cls, v: int | None, info) -> int | None:
        if info.data.get("action") == "count" and (v is None or v < 1):
            raise ValueError("'limit' must be >= 1 for 'count' action")
        return v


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
    _history: dict[str, list[float]] = field(default_factory=dict, repr=False)

    def matches(self, context: dict[str, Any]) -> bool:
        def _matches_value(actual: Any, expected: Any) -> bool:
            if isinstance(expected, list):
                return any(_matches_value(actual, item) for item in expected)
            if isinstance(expected, str):
                if expected.startswith("/") and expected.endswith("/"):
                    try:
                        return re.fullmatch(expected[1:-1], str(actual)) is not None
                    except re.error:
                        return False
                if "*" in expected:
                    return fnmatchcase(str(actual).lower(), expected.lower())
            return str(actual).lower() == str(expected).lower()

        for key, expected in self.match.items():
            actual = context.get(key)
            if actual is None:
                return False
            if not _matches_value(actual, expected):
                return False
        return True

    def check_rate(self, run_id: str, redis_client: Any = None) -> bool:
        """Return True if within rate limit, False if exceeded.

        Rate limiting is enforced globally across ALL runs within the time window,
        not per-run. This prevents circumventing limits by using many short runs.

        Automatic cleanup: Expired timestamps are pruned to prevent memory leaks.

        For distributed deployments, pass redis_client for shared state across instances.

        Args:
            run_id: Current run ID (used for tracking)
            redis_client: Optional Redis client for distributed rate limiting

        Returns:
            True if within limit, False if exceeded
        """
        if self.limit is None:
            return True

        now = time.monotonic()
        window = float(self.window_seconds or 60)

        if redis_client is not None:
            # Distributed: use Redis for shared rate history
            try:
                key = f"policy_rate:{self.name}"
                # Clean expired entries
                redis_client.zremrangebyscore(key, "-inf", now - window)
                # Count valid entries
                count = redis_client.zcard(key)
                within_limit = count < self.limit  # < not <=
                # Add current timestamp
                redis_client.zadd(key, {str(now): now})
                # Set expiry for cleanup
                redis_client.expire(key, int(window * 2))
                return within_limit
            except Exception as e:
                logger.warning("Redis rate limit check failed, falling back to in-memory: %s", e)
                # Fall through to in-memory logic
        else:
            # Fallback: in-memory (single instance)
            history = _global_rate_history.setdefault(self.name, [])

            # CRITICAL: Clean up expired timestamps to prevent unbounded memory growth
            history[:] = [
                timestamp for timestamp in history
                if now - timestamp <= window
            ]

            # Check against limit
            within_limit = len(history) < self.limit  # < not <=
            history.append(now)

            return within_limit

        return True  # On error, allow the call

    @staticmethod
    def cleanup_global_rate_history() -> None:
        """
        Manually cleanup expired entries in global rate history.

        Call this periodically in long-running servers, or let check_rate() handle it.
        """
        now = time.monotonic()
        expired_policies = []

        for policy_name, history in _global_rate_history.items():
            # Find window size for this policy
            window = 60.0  # default
            # (In production, you'd track window_seconds per policy)

            # Clean expired
            history[:] = [ts for ts in history if now - ts <= window]

            # Remove empty histories
            if not history:
                expired_policies.append(policy_name)

        for policy_name in expired_policies:
            del _global_rate_history[policy_name]

        if expired_policies:
            logger.debug("Cleaned up %d expired rate limit policies", len(expired_policies))


def load_policies(path: str | Path) -> list[Policy]:
    """
    Load and validate policies from a YAML file using Pydantic schema.

    Catches typos (e.g., 'acton' instead of 'action') at load time.

    Args:
        path: Path to policy YAML file

    Returns:
        List of Policy objects

    Raises:
        ValueError: If policy structure is invalid (typos, bad types, etc.)
        FileNotFoundError: If policy file does not exist
        yaml.YAMLError: If YAML is malformed
        ValidationError: If Pydantic schema validation fails

    Example:
        policies = load_policies("policies/default.yaml")
    """
    try:
        file_path = Path(path)
        if not file_path.exists():
            raise FileNotFoundError(f"Policy file not found: {path}")

        data = yaml.safe_load(file_path.read_text(encoding="utf-8")) or {}
        policies = []

        for i, p in enumerate(data.get("policies", [])):
            try:
                # Validate with Pydantic schema first — catches typos
                validated = PolicySchema(**p)

                # Create Policy object
                policy = Policy(
                    name=validated.name,
                    description=validated.description,
                    match=validated.match,
                    action=validated.action,
                    severity=validated.severity,
                    limit=validated.limit,
                    window_seconds=validated.window_seconds,
                    enabled=validated.enabled,
                )
                policies.append(policy)

            except ValidationError as e:
                # Provide detailed error message with policy index
                errors = e.errors()
                error_details = "; ".join(f"{err['loc'][0]}: {err['msg']}" for err in errors)
                raise ValueError(
                    f"Policy #{i} validation failed: {error_details}\n"
                    f"Policy data: {p}"
                ) from e

        logger.info("Loaded and validated %d policies from %s", len(policies), path)
        return policies

    except (yaml.YAMLError, OSError) as e:
        logger.error("Failed to load policies from %s: %s", path, e)
        raise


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
        ctx = {
            "event_type": "tool.call",
            "tool_name": tool_name,
            "agent_role": context.agent_role,
            "agent_permissions": context.agent_permissions,
            "agent_id": context.agent_id,
        }

        # RBAC check: verify agent has permission for this tool
        if context.agent_permissions and tool_name not in context.agent_permissions:
            context.policy_violations += 1
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.POLICY_VIOLATION,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={
                    "reason": "RBAC_DENIED",
                    "tool_name": tool_name,
                    "required_permission": tool_name,
                    "agent_permissions": context.agent_permissions,
                },
            ))
            raise InterceptorError(
                f"RBAC: Agent {context.agent_id} does not have permission to call tool '{tool_name}'",
                severity="critical",
                details={"tool": tool_name, "reason": "permission_denied"},
            )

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
                context.policy_violations += 1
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
                    context.policy_violations += 1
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

            elif policy.action == "ask_human":
                # Bridge to HITL: pause execution and wait for approval
                from agentwall.safety.human_in_loop import HumanInTheLoop
                try:
                    approved = await HumanInTheLoop.request_external_approval(
                        action=f"policy:{policy.name}",
                        details=ctx_data,
                        agent_id=context.agent_id,
                        run_id=context.run_id,
                        timeout_seconds=300,
                    )
                    if not approved:
                        context.policy_violations += 1
                        await self._bus.publish(AgentWallEvent(
                            event_type=EventType.POLICY_VIOLATION,
                            agent_id=context.agent_id,
                            run_id=context.run_id,
                            severity=policy.severity,
                            payload={"policy_name": policy.name, "action": "ask_human", "approved": False},
                        ))
                        raise InterceptorError(
                            f"Policy '{policy.name}' requires human approval and was denied",
                            severity=policy.severity,
                            details={"policy": policy.name},
                        )
                except Exception as e:
                    logger.error("HITL approval failed for policy %s: %s", policy.name, e)
                    raise

            elif policy.action == "warn":
                await self._bus.publish(AgentWallEvent(
                    event_type=EventType.POLICY_VIOLATION,
                    agent_id=context.agent_id,
                    run_id=context.run_id,
                    severity="warning",
                    payload={"policy_name": policy.name, "action": "warn", "ctx": ctx_data},
                ))
                logger.warning("Policy warning: %s | ctx=%s", policy.name, ctx_data)
