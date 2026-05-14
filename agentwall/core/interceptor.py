"""Middleware interceptor chain — the hot path every agent call passes through.

This module implements the core of AgentWall: a priority-ordered chain of
security, reliability, observability, and governance interceptors that run
around every agent step without requiring code changes.

Key concepts:
- Interceptors: Individual plugins (prompt injection detector, PII redactor, etc.)
- InterceptorChain: Ordered execution of interceptors around agent steps
- InterceptorError: Raised when a policy violation or threat is detected
- RunContext: Thread-safe state tracking for the current agent execution

Architecture:
  Agent Code
     ↓ before_llm
  ┌─────────────────────┐
  │  Interceptor Chain  │
  │  1. Injection check  │
  │  2. PII redaction    │
  │  3. Tool validation  │
  │  ... (ordered by priority)
  │  N. Audit logging    │
  └─────────────────────┘
     ↓ after_llm
  Agent Response
"""
from __future__ import annotations

import asyncio
import functools
import logging
from typing import Any, Callable

from agentwall.core.context import RunContext, get_current_context, reset_current_context, set_current_context

logger = logging.getLogger("agentwall.interceptor")


class InterceptorError(Exception):
    """
    Raised when an interceptor detects a violation and blocks execution.

    Provides detailed context for observability and compliance auditing.

    Attributes:
        message: Human-readable error description
        severity: critical|high|medium|low - determines alert thresholds
        details: Dict with context (tool_name, agent_id, threat_type, etc.)
    """

    def __init__(self, message: str, severity: str = "critical", details: dict | None = None):
        super().__init__(message)
        self.severity = severity
        self.details = details or {}


class Interceptor:
    """
    Base class for all AgentWall security/reliability/observability interceptors.

    Interceptors are plugins that hook into the agent execution lifecycle.
    They can inspect/modify messages, tool calls, and responses without
    requiring changes to agent code.

    Attributes:
        name: Unique identifier (e.g., "prompt_injection", "pii_detector")
        priority: Lower number = runs first (10 = first, 90 = last)
                 Use: 10-20 (security), 30-40 (reliability), 80-90 (observability)

    Methods:
        before_llm: Inspect/modify messages before LLM call
        after_llm: Inspect/modify LLM response
        before_tool: Inspect/modify tool call arguments
        after_tool: Inspect/modify tool call results
        on_step_start: Hook at start of agent reasoning step
        on_step_end: Hook at end of agent reasoning step

    Raises:
        InterceptorError: To block execution when policy violated
    """

    name: str = "base"
    priority: int = 50

    async def before_llm(self, messages: list[dict], context: RunContext) -> list[dict]:
        """Intercept and potentially modify LLM input messages."""
        return messages

    async def after_llm(self, response: Any, context: RunContext) -> Any:
        """Intercept and potentially modify LLM response."""
        return response

    async def before_tool(self, tool_name: str, args: dict, context: RunContext) -> dict:
        """Intercept and validate tool call arguments."""
        return args

    async def after_tool(self, tool_name: str, result: Any, context: RunContext) -> Any:
        """Intercept and potentially modify tool result."""
        return result

    async def on_step_start(self, step_data: dict, context: RunContext) -> dict:
        """Hook at the start of an agent reasoning loop."""
        return step_data

    async def on_step_end(self, step_result: dict, context: RunContext) -> dict:
        """Hook at the end of an agent reasoning loop."""
        return step_result


class InterceptorChain:
    """
    Ordered chain of interceptors that run around agent steps.

    Interceptors execute in priority order (lower = first).
    If any interceptor raises InterceptorError, execution is blocked immediately.
    Non-fatal interceptor errors are logged as warnings, not fatal.

    Execution order (typical):
        1. on_step_start (observability)
        2. before_llm (security: injection detection, PII redaction)
        3. LLM call
        4. after_llm (modify response)
        5. before_tool (validate tool calls)
        6. Tool execution
        7. after_tool (modify tool results)
        8. on_step_end (audit logging)
    """

    def __init__(self, interceptors: list[Interceptor] | None = None) -> None:
        """Initialize chain with optional list of interceptors."""
        self._interceptors: list[Interceptor] = sorted(
            interceptors or [], key=lambda x: x.priority
        )

    def add(self, interceptor: Interceptor) -> None:
        """Add interceptor to chain (automatically re-sorted by priority)."""
        self._interceptors.append(interceptor)
        self._interceptors.sort(key=lambda x: x.priority)

    async def run_before_llm(self, messages: list[dict], ctx: RunContext) -> list[dict]:
        """Execute all before_llm interceptors in priority order."""
        for icp in self._interceptors:
            try:
                messages = await icp.before_llm(messages, ctx)
            except InterceptorError as e:
                # Add context and re-raise
                e.details.update({
                    "stage": "before_llm",
                    "interceptor": icp.name,
                    "agent_id": ctx.agent_id,
                    "run_id": ctx.run_id,
                })
                raise
            except Exception as e:
                logger.warning(
                    "Interceptor %s.before_llm raised non-fatal exception: %s (run_id=%s)",
                    icp.name, e, ctx.run_id
                )
        return messages

    async def run_after_llm(self, response: Any, ctx: RunContext) -> Any:
        """Execute all after_llm interceptors in reverse priority order."""
        for icp in reversed(self._interceptors):
            try:
                response = await icp.after_llm(response, ctx)
            except InterceptorError as e:
                e.details.update({
                    "stage": "after_llm",
                    "interceptor": icp.name,
                    "agent_id": ctx.agent_id,
                    "run_id": ctx.run_id,
                })
                raise
            except Exception as e:
                logger.warning(
                    "Interceptor %s.after_llm raised non-fatal exception: %s (run_id=%s)",
                    icp.name, e, ctx.run_id
                )
        return response

    async def run_before_tool(self, tool_name: str, args: dict, ctx: RunContext) -> dict:
        """Execute all before_tool interceptors in priority order."""
        for icp in self._interceptors:
            try:
                args = await icp.before_tool(tool_name, args, ctx)
            except InterceptorError as e:
                e.details.update({
                    "stage": "before_tool",
                    "interceptor": icp.name,
                    "tool_name": tool_name,
                    "agent_id": ctx.agent_id,
                    "run_id": ctx.run_id,
                })
                raise
            except Exception as e:
                logger.warning(
                    "Interceptor %s.before_tool(%s) raised non-fatal exception: %s (run_id=%s)",
                    icp.name, tool_name, e, ctx.run_id
                )
        return args

    async def run_after_tool(self, tool_name: str, result: Any, ctx: RunContext) -> Any:
        """Execute all after_tool interceptors in reverse priority order."""
        for icp in reversed(self._interceptors):
            try:
                result = await icp.after_tool(tool_name, result, ctx)
            except InterceptorError as e:
                e.details.update({
                    "stage": "after_tool",
                    "interceptor": icp.name,
                    "tool_name": tool_name,
                    "agent_id": ctx.agent_id,
                    "run_id": ctx.run_id,
                })
                raise
            except Exception as e:
                logger.warning(
                    "Interceptor %s.after_tool(%s) raised non-fatal exception: %s (run_id=%s)",
                    icp.name, tool_name, e, ctx.run_id
                )
        return result

    async def run_on_step_start(self, step_data: dict, ctx: RunContext) -> dict:
        for icp in self._interceptors:
            try:
                step_data = await icp.on_step_start(step_data, ctx)
            except InterceptorError:
                raise
            except Exception as e:
                logger.warning("Interceptor %s.on_step_start failed: %s", icp.name, e)
        return step_data

    async def run_on_step_end(self, step_result: dict, ctx: RunContext) -> dict:
        for icp in reversed(self._interceptors):
            try:
                step_result = await icp.on_step_end(step_result, ctx)
            except InterceptorError:
                raise
            except Exception as e:
                logger.warning("Interceptor %s.on_step_end failed: %s", icp.name, e)
        return step_result


def wall_guard(chain: InterceptorChain):
    """Decorator that wraps any async callable with the interceptor chain."""
    def decorator(fn: Callable) -> Callable:
        @functools.wraps(fn)
        async def wrapper(*args, **kwargs):
            ctx = get_current_context()
            if ctx is None:
                ctx = RunContext()
                token = set_current_context(ctx)
            else:
                token = None

            step_data = {"args": args, "kwargs": kwargs, "fn": fn.__name__}
            step_data = await chain.run_on_step_start(step_data, ctx)

            try:
                result = await fn(*args, **kwargs)
                step_result = {"result": result}
                step_result = await chain.run_on_step_end(step_result, ctx)
                return step_result["result"]
            finally:
                if token is not None:
                    reset_current_context(token)

        return wrapper
    return decorator
