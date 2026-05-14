"""
OpenAI Agents SDK integration for AgentWall.

Wraps the OpenAI Agents SDK (openai-agents package, formerly Swarm) to
inject AgentWall security checks at every agent handoff, tool call,
and LLM interaction boundary.

Supports:
- Agent.run() and Agent.run_sync() wrapping
- Tool call interception via function_tool decorators
- Handoff security scanning
- Triage agent pattern support
"""
from __future__ import annotations

import asyncio
import functools
import logging
from typing import Any, Callable, TypeVar

from agentwall.core.context import RunContext, get_current_context, set_current_context, reset_current_context
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import InterceptorError

logger = logging.getLogger("agentwall.integrations.openai_agents")

F = TypeVar("F", bound=Callable)


class OpenAIAgentsWall:
    """
    AgentWall integration for the OpenAI Agents SDK.

    Usage::

        from agents import Agent, Runner
        from agentwall import AgentWall
        from agentwall.integrations.openai_agents_wall import OpenAIAgentsWall

        wall = AgentWall()
        await wall.start()

        oa_wall = OpenAIAgentsWall(wall)

        # Wrap a Runner
        runner = oa_wall.wrap_runner(Runner)

        # Or use as context manager per-run
        async with oa_wall.guard_run(agent_id="triage-agent") as ctx:
            result = await Runner.run(my_agent, input="user query")
    """

    def __init__(self, wall: Any) -> None:
        self._wall = wall
        self._bus = get_bus()

    def guarded_tool(self, func: F, tool_name: str | None = None) -> F:
        """
        Wrap an OpenAI Agents SDK tool function with AgentWall checks.

        Usage::

            @oa_wall.guarded_tool
            def get_weather(city: str) -> str:
                return fetch_weather(city)
        """
        name = tool_name or func.__name__

        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            ctx = get_current_context() or RunContext(agent_id="openai_agents")
            try:
                checked_kwargs = await self._wall.check_tool_call(name, kwargs, ctx)
            except InterceptorError as e:
                logger.error("OpenAI Agents tool blocked | tool=%s reason=%s", name, e)
                raise
            result = await func(*args, **checked_kwargs)
            try:
                result = await self._wall.audit_tool_result(name, result, ctx)
            except InterceptorError as e:
                logger.warning("OpenAI Agents tool result flagged | tool=%s reason=%s", name, e)
            return result

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            ctx = get_current_context() or RunContext(agent_id="openai_agents")
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
            try:
                checked_kwargs = loop.run_until_complete(
                    self._wall.check_tool_call(name, kwargs, ctx)
                )
            except InterceptorError as e:
                logger.error("OpenAI Agents tool blocked | tool=%s reason=%s", name, e)
                raise
            result = func(*args, **checked_kwargs)
            return result

        if asyncio.iscoroutinefunction(func):
            return async_wrapper  # type: ignore[return-value]
        return sync_wrapper  # type: ignore[return-value]

    def guarded_agent(self, agent_cls: Any, agent_id: str | None = None) -> Any:
        """
        Wrap an OpenAI Agent class to inject security on every run.

        Usage::

            @oa_wall.guarded_agent
            class MyAgent(Agent):
                name = "my-agent"
                ...
        """
        wall = self._wall
        original_run = getattr(agent_cls, "_run_impl", None) or getattr(agent_cls, "run", None)
        if original_run is None:
            logger.warning("OpenAIAgentsWall: could not find run method on %s", agent_cls)
            return agent_cls

        @functools.wraps(original_run)
        async def guarded_run(self_agent: Any, *args: Any, **kwargs: Any) -> Any:
            _agent_id = agent_id or getattr(agent_cls, "name", agent_cls.__name__)
            async with wall.guard(agent_id=_agent_id) as ctx:
                # Check input messages if present
                input_data = kwargs.get("input") or (args[0] if args else None)
                if isinstance(input_data, str):
                    try:
                        await wall.check_messages([{"role": "user", "content": input_data}], ctx)
                    except InterceptorError as e:
                        logger.error("OpenAI Agent input blocked | agent=%s reason=%s", _agent_id, e)
                        raise
                return await original_run(self_agent, *args, **kwargs)

        setattr(agent_cls, original_run.__name__, guarded_run)
        return agent_cls

    def wrap_runner(self, runner_cls: Any) -> Any:
        """
        Monkey-patch a Runner class to add AgentWall guards.
        Returns the patched class.
        """
        wall = self._wall
        original_run = runner_cls.run
        original_run_sync = getattr(runner_cls, "run_sync", None)

        @staticmethod  # type: ignore[misc]
        async def guarded_run(agent: Any, input: Any, **kwargs: Any) -> Any:
            agent_id = getattr(agent, "name", type(agent).__name__)
            async with wall.guard(agent_id=agent_id) as ctx:
                if isinstance(input, str):
                    try:
                        await wall.check_messages([{"role": "user", "content": input}], ctx)
                    except InterceptorError as e:
                        logger.error("Runner.run blocked | agent=%s reason=%s", agent_id, e)
                        raise
                return await original_run.__func__(agent, input, **kwargs)

        runner_cls.run = guarded_run
        if original_run_sync:
            @staticmethod  # type: ignore[misc]
            def guarded_run_sync(agent: Any, input: Any, **kwargs: Any) -> Any:
                try:
                    loop = asyncio.get_running_loop()
                except RuntimeError:
                    loop = asyncio.new_event_loop()
                    asyncio.set_event_loop(loop)
                return loop.run_until_complete(guarded_run(agent, input, **kwargs))
            runner_cls.run_sync = guarded_run_sync

        return runner_cls

    def scan_handoff(self, source_agent: str, target_agent: str, context_vars: dict) -> None:
        """
        Scan agent handoff context for injection / PII before forwarding.
        Call this before performing a handoff in the OpenAI Agents SDK.
        """
        ctx = get_current_context() or RunContext(agent_id=source_agent)
        messages = []
        for key, value in context_vars.items():
            if isinstance(value, str):
                messages.append({"role": "user", "content": f"{key}: {value}"})

        if not messages:
            return

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)

        try:
            loop.run_until_complete(self._wall.check_messages(messages, ctx))
        except InterceptorError as e:
            logger.error(
                "Handoff blocked | %s → %s reason=%s",
                source_agent, target_agent, e,
            )
            raise
