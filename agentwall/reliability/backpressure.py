"""
Backpressure Guard — prevents agent pipeline overload.

Real incident (April 2026): Two agents talked to each other non-stop,
burning $47,000 in tokens while the team assumed the system was working.

Backpressure is the #1 operational problem in production agentic systems:
- Agent generates work faster than it can execute → queue overflow
- Retry storms: failed tool calls trigger exponential retries
- Token velocity: agents consuming tokens at unsustainable rates
- Concurrent agent explosion: one agent spawns 100 sub-agents

This guard implements:
1. Token velocity limiting — max tokens per second
2. Concurrent agent limiting — max simultaneous agent runs
3. Queue depth monitoring — warn when work queue is too deep
4. Spawn rate limiting — max sub-agents spawned per minute
5. Cost velocity — max USD per minute
6. Circuit breaker — stop all agents if system is overloaded

References:
- "Backpressure in Agent Pipelines" (tianpan.co, April 2026)
- "Token Economics of AI Agents" (tianpan.co, Feb 2026)
- OWASP Agentic Top 10 AA05: Resource Exhaustion
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.reliability.backpressure")


@dataclass
class BackpressureConfig:
    """Configuration for backpressure limits."""
    # Token velocity
    max_tokens_per_second: float = 1000.0       # tokens/sec across all agents
    max_tokens_per_minute: int = 50_000          # tokens/min per agent

    # Cost velocity
    max_cost_per_minute_usd: float = 5.0         # USD/min across all agents
    max_cost_per_hour_usd: float = 50.0          # USD/hour across all agents

    # Concurrency
    max_concurrent_agents: int = 10              # max simultaneous agent runs
    max_concurrent_tool_calls: int = 20          # max simultaneous tool calls

    # Spawn rate
    max_agent_spawns_per_minute: int = 20        # max new agents started/min

    # Circuit breaker
    circuit_breaker_threshold: int = 5           # errors before circuit opens
    circuit_breaker_timeout: float = 60.0        # seconds before retry

    # Queue depth
    max_queue_depth: int = 100                   # max pending operations
    queue_warn_threshold: float = 0.8            # warn at 80% capacity


class BackpressureGuard(Interceptor):
    """
    Production-grade backpressure guard for agentic systems.

    Prevents runaway costs and system overload from agent pipelines.

    Usage::

        from agentwall.reliability.backpressure import BackpressureGuard, BackpressureConfig

        guard = BackpressureGuard(BackpressureConfig(
            max_tokens_per_second=500,
            max_concurrent_agents=5,
            max_cost_per_minute_usd=2.0,
        ))
        wall.add_interceptor(guard)
    """

    name = "backpressure_guard"
    priority = 29  # After budget guard, before policy engine

    def __init__(self, config: BackpressureConfig | None = None) -> None:
        self._config = config or BackpressureConfig()

        # Token velocity tracking: sliding window of (timestamp, tokens)
        self._token_events: deque[tuple[float, int]] = deque(maxlen=10000)

        # Cost velocity tracking
        self._cost_events: deque[tuple[float, float]] = deque(maxlen=10000)

        # Concurrent agent tracking
        self._active_agents: set[str] = set()
        self._active_tool_calls: int = 0

        # Spawn rate tracking
        self._spawn_events: deque[float] = deque(maxlen=1000)

        # Circuit breaker state
        self._error_count: int = 0
        self._circuit_open: bool = False
        self._circuit_opened_at: float = 0.0

        # Queue depth
        self._queue_depth: int = 0

        # Lock for concurrent tool call counter
        self._tool_lock: asyncio.Lock = asyncio.Lock()

        self._bus = get_bus()

    # ------------------------------------------------------------------
    # Interceptor hooks
    # ------------------------------------------------------------------

    async def before_llm(self, messages: list[dict], context: RunContext) -> list[dict]:
        # Circuit breaker check
        await self._check_circuit_breaker(context)

        # Token velocity check (estimate input tokens)
        estimated_tokens = sum(len(m.get("content", "")) // 4 for m in messages)
        await self._check_token_velocity(estimated_tokens, context)

        # Cost velocity check
        await self._check_cost_velocity(context)

        return messages

    async def after_llm(self, response: Any, context: RunContext) -> Any:
        # Extract actual token usage and update velocity tracking
        tokens = self._extract_tokens(response)
        if tokens:
            self._record_tokens(tokens)
            cost = self._estimate_cost(tokens, response)
            self._record_cost(cost)

        return response

    async def before_tool(self, tool_name: str, args: dict, context: RunContext) -> dict:
        # Concurrent tool call limit — guarded by lock to prevent race conditions
        async with self._tool_lock:
            if self._active_tool_calls >= self._config.max_concurrent_tool_calls:
                await self._bus.publish(AgentWallEvent(
                    event_type=EventType.ANOMALY_DETECTED,
                    agent_id=context.agent_id,
                    run_id=context.run_id,
                    severity="warning",
                    payload={
                        "threat": "concurrent_tool_limit_exceeded",
                        "active_calls": self._active_tool_calls,
                        "limit": self._config.max_concurrent_tool_calls,
                    },
                ))
                raise InterceptorError(
                    f"Backpressure: concurrent tool call limit reached "
                    f"({self._active_tool_calls}/{self._config.max_concurrent_tool_calls})",
                    severity="warning",
                )
            self._active_tool_calls += 1
        return args

    async def after_tool(self, tool_name: str, result: Any, context: RunContext) -> Any:
        async with self._tool_lock:
            self._active_tool_calls = max(0, self._active_tool_calls - 1)
        return result

    async def on_step_start(self, step_data: dict, context: RunContext) -> dict:
        # Track agent as active
        self._active_agents.add(context.run_id)

        # Concurrent agent limit
        if len(self._active_agents) > self._config.max_concurrent_agents:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.ANOMALY_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="warning",
                payload={
                    "threat": "concurrent_agent_limit_exceeded",
                    "active_agents": len(self._active_agents),
                    "limit": self._config.max_concurrent_agents,
                },
            ))
            raise InterceptorError(
                f"Backpressure: concurrent agent limit reached "
                f"({len(self._active_agents)}/{self._config.max_concurrent_agents})",
                severity="warning",
            )

        # Spawn rate check
        await self._check_spawn_rate(context)

        # Queue depth warning
        self._queue_depth += 1
        if self._queue_depth > self._config.max_queue_depth * self._config.queue_warn_threshold:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.ANOMALY_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="warning",
                payload={
                    "threat": "queue_depth_warning",
                    "depth": self._queue_depth,
                    "max": self._config.max_queue_depth,
                    "pct": self._queue_depth / self._config.max_queue_depth,
                },
            ))

        return step_data

    async def on_step_end(self, step_result: dict, context: RunContext) -> dict:
        self._active_agents.discard(context.run_id)
        self._queue_depth = max(0, self._queue_depth - 1)
        return step_result

    # ------------------------------------------------------------------
    # Internal checks
    # ------------------------------------------------------------------

    async def _check_circuit_breaker(self, context: RunContext) -> None:
        if not self._circuit_open:
            return

        elapsed = time.time() - self._circuit_opened_at
        if elapsed > self._config.circuit_breaker_timeout:
            # Try to close circuit
            self._circuit_open = False
            self._error_count = 0
            logger.info("Backpressure circuit breaker closed after %.1fs", elapsed)
            return

        await self._bus.publish(AgentWallEvent(
            event_type=EventType.ANOMALY_DETECTED,
            agent_id=context.agent_id,
            run_id=context.run_id,
            severity="critical",
            payload={
                "threat": "circuit_breaker_open",
                "error_count": self._error_count,
                "retry_in": self._config.circuit_breaker_timeout - elapsed,
            },
        ))
        raise InterceptorError(
            f"Backpressure circuit breaker is OPEN. "
            f"Too many errors ({self._error_count}). "
            f"Retry in {self._config.circuit_breaker_timeout - elapsed:.1f}s",
            severity="critical",
        )

    async def _check_token_velocity(self, tokens: int, context: RunContext) -> None:
        now = time.time()
        self._token_events.append((now, tokens))

        # Tokens in last second
        recent_tokens = sum(
            t for ts, t in self._token_events
            if now - ts <= 1.0
        )

        if recent_tokens > self._config.max_tokens_per_second:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.ANOMALY_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="warning",
                payload={
                    "threat": "token_velocity_exceeded",
                    "tokens_per_second": recent_tokens,
                    "limit": self._config.max_tokens_per_second,
                },
            ))
            # Add backpressure delay instead of hard block
            delay = recent_tokens / self._config.max_tokens_per_second - 1.0
            if delay > 0:
                logger.warning(
                    "Token velocity exceeded — applying backpressure delay %.2fs", delay
                )
                await asyncio.sleep(min(delay, 5.0))

    async def _check_cost_velocity(self, context: RunContext) -> None:
        now = time.time()

        # Cost in last minute
        cost_per_minute = sum(
            c for ts, c in self._cost_events
            if now - ts <= 60.0
        )

        if cost_per_minute > self._config.max_cost_per_minute_usd:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.BUDGET_EXCEEDED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={
                    "threat": "cost_velocity_exceeded",
                    "cost_per_minute": cost_per_minute,
                    "limit": self._config.max_cost_per_minute_usd,
                },
            ))
            raise InterceptorError(
                f"Backpressure: cost velocity ${cost_per_minute:.2f}/min exceeds "
                f"limit ${self._config.max_cost_per_minute_usd:.2f}/min",
                severity="critical",
            )

        # Cost in last hour
        cost_per_hour = sum(
            c for ts, c in self._cost_events
            if now - ts <= 3600.0
        )

        if cost_per_hour > self._config.max_cost_per_hour_usd:
            raise InterceptorError(
                f"Backpressure: hourly cost ${cost_per_hour:.2f} exceeds "
                f"limit ${self._config.max_cost_per_hour_usd:.2f}",
                severity="critical",
            )

    async def _check_spawn_rate(self, context: RunContext) -> None:
        now = time.time()
        self._spawn_events.append(now)

        # Spawns in last minute
        recent_spawns = sum(1 for ts in self._spawn_events if now - ts <= 60.0)

        if recent_spawns > self._config.max_agent_spawns_per_minute:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.ANOMALY_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="warning",
                payload={
                    "threat": "agent_spawn_rate_exceeded",
                    "spawns_per_minute": recent_spawns,
                    "limit": self._config.max_agent_spawns_per_minute,
                },
            ))
            raise InterceptorError(
                f"Backpressure: agent spawn rate {recent_spawns}/min exceeds "
                f"limit {self._config.max_agent_spawns_per_minute}/min",
                severity="warning",
            )

    def _record_tokens(self, tokens: int) -> None:
        self._token_events.append((time.time(), tokens))

    def _record_cost(self, cost: float) -> None:
        if cost > 0:
            self._cost_events.append((time.time(), cost))

    def record_error(self) -> None:
        """Record an error for circuit breaker tracking."""
        self._error_count += 1
        if self._error_count >= self._config.circuit_breaker_threshold:
            self._circuit_open = True
            self._circuit_opened_at = time.time()
            logger.error(
                "Backpressure circuit breaker OPENED after %d errors",
                self._error_count,
            )

    @staticmethod
    def _extract_tokens(response: Any) -> int | None:
        if hasattr(response, "usage"):
            usage = response.usage
            if hasattr(usage, "total_tokens"):
                return usage.total_tokens
        if isinstance(response, dict) and "usage" in response:
            u = response["usage"]
            return u.get("total_tokens", 0)
        return None

    @staticmethod
    def _estimate_cost(tokens: int, response: Any) -> float:
        model = ""
        if hasattr(response, "model"):
            model = response.model or ""
        elif isinstance(response, dict):
            model = response.get("model", "")

        rates = {
            "gpt-4o": 0.0075, "gpt-4": 0.045, "gpt-3.5": 0.002,
            "claude-3-opus": 0.045, "claude-3-sonnet": 0.009,
            "claude-3-haiku": 0.00125, "gemini-pro": 0.0035,
        }
        for key, rate in rates.items():
            if key in model.lower():
                return tokens / 1000 * rate
        return tokens / 1000 * 0.01

    def get_metrics(self) -> dict:
        """Return current backpressure metrics."""
        now = time.time()
        return {
            "active_agents": len(self._active_agents),
            "active_tool_calls": self._active_tool_calls,
            "queue_depth": self._queue_depth,
            "tokens_per_second": sum(t for ts, t in self._token_events if now - ts <= 1.0),
            "tokens_per_minute": sum(t for ts, t in self._token_events if now - ts <= 60.0),
            "cost_per_minute_usd": sum(c for ts, c in self._cost_events if now - ts <= 60.0),
            "cost_per_hour_usd": sum(c for ts, c in self._cost_events if now - ts <= 3600.0),
            "circuit_breaker_open": self._circuit_open,
            "error_count": self._error_count,
            "spawns_per_minute": sum(1 for ts in self._spawn_events if now - ts <= 60.0),
        }
