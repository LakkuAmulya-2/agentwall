"""
Pydantic AI integration for AgentWall.

Wraps pydantic-ai Agent to inject security checks at tool calls,
model responses, and run boundaries.

Supports:
- Agent.run() / Agent.run_sync() / Agent.run_stream() wrapping
- Tool dependency injection with security scanning
- Result validation hooks
"""
from __future__ import annotations

import asyncio
import functools
import logging
from typing import Any, Callable, TypeVar

from agentwall.core.context import RunContext, get_current_context
from agentwall.core.interceptor import InterceptorError

logger = logging.getLogger("agentwall.integrations.pydantic_ai")

F = TypeVar("F", bound=Callable)


class PydanticAIWall:
    """
    AgentWall integration for Pydantic AI.

    Usage::

        from pydantic_ai import Agent
        from agentwall import AgentWall
        from agentwall.integrations.pydantic_ai_wall import PydanticAIWall

        wall = AgentWall()
        await wall.start()

        pai_wall = PydanticAIWall(wall)
        agent = Agent("openai:gpt-4o", system_prompt="You are a helpful assistant")

        # Wrap the agent
        guarded_agent = pai_wall.wrap_agent(agent, agent_id="my-pai-agent")

        # Run normally — security checks happen automatically
        result = await guarded_agent.run("What is the capital of France?")
    """

    def __init__(self, wall: Any) -> None:
        self._wall = wall

    def wrap_agent(self, agent: Any, agent_id: str = "pydantic_ai_agent") -> Any:
        """
        Wrap a Pydantic AI Agent instance with AgentWall guards.
        Returns a proxy object with the same interface.
        """
        return _PydanticAIAgentProxy(agent, self._wall, agent_id)

    def guarded_tool(self, func: F) -> F:
        """
        Decorator for Pydantic AI tools (used with @agent.tool).

        Usage::

            @agent.tool
            @pai_wall.guarded_tool
            async def get_data(ctx: RunContext, query: str) -> str:
                return fetch(query)
        """
        tool_name = func.__name__

        @functools.wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            # pydantic-ai passes RunContext as first arg
            run_ctx_arg = args[0] if args and hasattr(args[0], "deps") else None
            aw_ctx = get_current_context() or RunContext(agent_id="pydantic_ai")

            try:
                await self._wall.check_tool_call(tool_name, kwargs, aw_ctx)
            except InterceptorError as e:
                logger.error("Pydantic AI tool blocked | %s | %s", tool_name, e)
                raise

            result = await func(*args, **kwargs)

            try:
                result = await self._wall.audit_tool_result(tool_name, result, aw_ctx)
            except InterceptorError as e:
                logger.warning("Pydantic AI tool result flagged | %s | %s", tool_name, e)

            return result

        return wrapper  # type: ignore[return-value]


class _PydanticAIAgentProxy:
    """Proxy that wraps a Pydantic AI Agent with AgentWall security checks."""

    def __init__(self, agent: Any, wall: Any, agent_id: str) -> None:
        self._agent = agent
        self._wall = wall
        self._agent_id = agent_id

    async def run(self, user_prompt: str, **kwargs: Any) -> Any:
        async with self._wall.guard(agent_id=self._agent_id) as ctx:
            try:
                await self._wall.check_messages(
                    [{"role": "user", "content": user_prompt}], ctx
                )
            except InterceptorError as e:
                logger.error("Pydantic AI run blocked | agent=%s | %s", self._agent_id, e)
                raise
            result = await self._agent.run(user_prompt, **kwargs)
            # Scan result data
            result_str = str(getattr(result, "data", result))
            try:
                await self._wall.audit_tool_result("llm_response", result_str, ctx)
            except InterceptorError as e:
                logger.warning("Pydantic AI result flagged | %s", e)
            return result

    def run_sync(self, user_prompt: str, **kwargs: Any) -> Any:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        return loop.run_until_complete(self.run(user_prompt, **kwargs))

    async def run_stream(self, user_prompt: str, **kwargs: Any):
        """Streaming run with input scanning (output scanning not applied to stream chunks)."""
        async with self._wall.guard(agent_id=self._agent_id) as ctx:
            try:
                await self._wall.check_messages(
                    [{"role": "user", "content": user_prompt}], ctx
                )
            except InterceptorError as e:
                logger.error("Pydantic AI stream blocked | agent=%s | %s", self._agent_id, e)
                raise
            async with self._agent.run_stream(user_prompt, **kwargs) as stream:
                yield stream

    def __getattr__(self, name: str) -> Any:
        return getattr(self._agent, name)
