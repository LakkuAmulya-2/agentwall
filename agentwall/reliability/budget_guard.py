"""
Token and cost budget enforcement.

Tracks cumulative token usage and estimated USD cost.
Blocks new LLM calls once the budget is exhausted.

Cost estimates use a conservative default; override per model via config.
"""
from __future__ import annotations

import logging
from typing import Any

from agentwall.core.config import ReliabilityConfig
from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.reliability.budget")

# Cost per 1K tokens (input+output blended estimate) by model family.
# MOST-SPECIFIC PREFIXES FIRST — order matters because matching uses
# longest-prefix semantics to avoid "gpt-4" capturing "gpt-4o" pricing.
_COST_PER_1K: tuple[tuple[str, float], ...] = (
    # OpenAI
    ("gpt-4o-mini", 0.000375),
    ("gpt-4o", 0.0075),
    ("gpt-4-turbo", 0.020),
    ("gpt-4.1", 0.010),
    ("gpt-4", 0.045),
    ("gpt-3.5", 0.002),
    ("o1-mini", 0.012),
    ("o1", 0.060),
    # Anthropic
    ("claude-opus-4", 0.045),
    ("claude-sonnet-4", 0.009),
    ("claude-haiku-4", 0.0015),
    ("claude-3-opus", 0.045),
    ("claude-3-sonnet", 0.009),
    ("claude-3-haiku", 0.00125),
    ("claude-3.5-sonnet", 0.009),
    ("claude-3.5-haiku", 0.0015),
    # Google
    ("gemini-2.0-flash", 0.000375),
    ("gemini-1.5-pro", 0.0035),
    ("gemini-1.5-flash", 0.000375),
    ("gemini-pro", 0.0035),
    ("gemma-3-27b", 0.00075),
    ("gemma-3-12b", 0.00035),
    ("gemma-3-4b", 0.0001),
    ("gemma-3-1b", 0.00005),
    ("gemma-3", 0.0001),
    # Meta / Mistral
    ("llama-3", 0.0006),
    ("mistral-large", 0.008),
    ("mixtral-8x7b", 0.0006),
)

_DEFAULT_RATE = 0.01


def estimate_cost(tokens: int, model: str = "default") -> float:
    """Look up cost rate by longest matching prefix (case-insensitive).

    Returns USD cost for *tokens* using the most specific match in
    ``_COST_PER_1K``; falls back to ``_DEFAULT_RATE`` for unknown models.
    """
    if not model:
        return tokens / 1000 * _DEFAULT_RATE
    needle = model.lower()
    # Longest-match wins
    best_key, best_rate = "", _DEFAULT_RATE
    for key, rate in _COST_PER_1K:
        if key in needle and len(key) > len(best_key):
            best_key, best_rate = key, rate
    return tokens / 1000 * best_rate


class BudgetGuardInterceptor(Interceptor):
    name = "budget_guard"
    priority = 28

    def __init__(self, config: ReliabilityConfig) -> None:
        self._max_tokens = config.max_tokens_per_run
        self._max_cost = config.max_cost_usd
        self._bus = get_bus()

    async def before_llm(self, messages: list[dict], context: RunContext) -> list[dict]:
        if context.total_tokens_used >= self._max_tokens:
            await self._emit_exceeded(context, "token_budget", context.total_tokens_used, self._max_tokens)
            raise InterceptorError(
                f"Token budget exceeded: {context.total_tokens_used:,} >= {self._max_tokens:,}",
                severity="critical",
            )

        if context.total_cost_usd >= self._max_cost:
            await self._emit_exceeded(context, "cost_budget", context.total_cost_usd, self._max_cost)
            raise InterceptorError(
                f"Cost budget exceeded: ${context.total_cost_usd:.4f} >= ${self._max_cost:.2f}",
                severity="critical",
            )

        return messages

    async def after_llm(self, response: Any, context: RunContext) -> Any:
        """Extract token usage from response if available."""
        tokens = self._extract_tokens(response)
        if tokens:
            model = self._extract_model(response)
            context.total_tokens_used += tokens
            context.total_cost_usd += estimate_cost(tokens, model)

            pct_tokens = context.total_tokens_used / self._max_tokens * 100
            pct_cost = context.total_cost_usd / self._max_cost * 100

            if pct_tokens >= 80 or pct_cost >= 80:
                await self._bus.publish(AgentWallEvent(
                    event_type=EventType.ANOMALY_DETECTED,
                    agent_id=context.agent_id,
                    run_id=context.run_id,
                    severity="warning",
                    payload={
                        "reason": "budget_80pct",
                        "tokens_used": context.total_tokens_used,
                        "tokens_pct": pct_tokens,
                        "cost_usd": context.total_cost_usd,
                        "cost_pct": pct_cost,
                    },
                ))
        return response

    async def _emit_exceeded(self, ctx: RunContext, kind: str, current: Any, limit: Any) -> None:
        await self._bus.publish(AgentWallEvent(
            event_type=EventType.BUDGET_EXCEEDED,
            agent_id=ctx.agent_id,
            run_id=ctx.run_id,
            severity="critical",
            payload={"kind": kind, "current": current, "limit": limit},
        ))

    @staticmethod
    def _extract_tokens(response: Any) -> int | None:
        if hasattr(response, "usage"):
            usage = response.usage
            if hasattr(usage, "total_tokens"):
                return usage.total_tokens
            return (getattr(usage, "prompt_tokens", 0) or 0) + (getattr(usage, "completion_tokens", 0) or 0)
        if isinstance(response, dict) and "usage" in response:
            u = response["usage"]
            return u.get("total_tokens") or (u.get("prompt_tokens", 0) + u.get("completion_tokens", 0))
        return None

    @staticmethod
    def _extract_model(response: Any) -> str:
        if hasattr(response, "model"):
            return response.model or "default"
        if isinstance(response, dict):
            return response.get("model", "default")
        return "default"
