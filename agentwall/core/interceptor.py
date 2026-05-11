"""Middleware interceptor chain — the hot path every agent call passes through."""
from __future__ import annotations

import asyncio
import functools
import logging
from typing import Any, Callable

from agentwall.core.context import RunContext, get_current_context, set_current_context

logger = logging.getLogger("agentwall.interceptor")


class InterceptorError(Exception):
    """Raised when a check blocks execution."""

    def __init__(self, message: str, severity: str = "critical", details: dict | None = None):
        super().__init__(message)
        self.severity = severity
        self.details = details or {}


class Interceptor:
    """Base class for all AgentWall interceptors."""

    name: str = "base"
    priority: int = 50  # lower = runs first

    async def before_llm(self, messages: list[dict], context: RunContext) -> list[dict]:
        return messages

    async def after_llm(self, response: Any, context: RunContext) -> Any:
        return response

    async def before_tool(self, tool_name: str, args: dict, context: RunContext) -> dict:
        return args

    async def after_tool(self, tool_name: str, result: Any, context: RunContext) -> Any:
        return result

    async def on_step_start(self, step_data: dict, context: RunContext) -> dict:
        return step_data

    async def on_step_end(self, step_result: dict, context: RunContext) -> dict:
        return step_result


class InterceptorChain:
    def __init__(self, interceptors: list[Interceptor] | None = None) -> None:
        self._interceptors: list[Interceptor] = sorted(
            interceptors or [], key=lambda x: x.priority
        )

    def add(self, interceptor: Interceptor) -> None:
        self._interceptors.append(interceptor)
        self._interceptors.sort(key=lambda x: x.priority)

    async def run_before_llm(self, messages: list[dict], ctx: RunContext) -> list[dict]:
        for icp in self._interceptors:
            try:
                messages = await icp.before_llm(messages, ctx)
            except InterceptorError:
                raise
            except Exception as e:
                logger.warning("Interceptor %s.before_llm failed: %s", icp.name, e)
        return messages

    async def run_after_llm(self, response: Any, ctx: RunContext) -> Any:
        for icp in reversed(self._interceptors):
            try:
                response = await icp.after_llm(response, ctx)
            except InterceptorError:
                raise
            except Exception as e:
                logger.warning("Interceptor %s.after_llm failed: %s", icp.name, e)
        return response

    async def run_before_tool(self, tool_name: str, args: dict, ctx: RunContext) -> dict:
        for icp in self._interceptors:
            try:
                args = await icp.before_tool(tool_name, args, ctx)
            except InterceptorError:
                raise
            except Exception as e:
                logger.warning("Interceptor %s.before_tool failed: %s", icp.name, e)
        return args

    async def run_after_tool(self, tool_name: str, result: Any, ctx: RunContext) -> Any:
        for icp in reversed(self._interceptors):
            try:
                result = await icp.after_tool(tool_name, result, ctx)
            except InterceptorError:
                raise
            except Exception as e:
                logger.warning("Interceptor %s.after_tool failed: %s", icp.name, e)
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
                    from contextvars import copy_context
                    _current_ctx_var = None  # context exits naturally

        return wrapper
    return decorator
