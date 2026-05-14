"""
CrewAI integration.

Wraps CrewAI tools and crews with AgentWall protection.
Compatible with CrewAI >= 0.30.
"""
from __future__ import annotations

import asyncio
import functools
import logging
from typing import Any, Callable, Optional

from agentwall.core.context import RunContext, get_current_context, set_current_context
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import InterceptorError

logger = logging.getLogger("agentwall.integrations.crewai")


def _run_sync(coro: Any) -> Any:
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    raise RuntimeError(
        "CrewAI sync wrapper cannot be used inside an active event loop. "
        "Use the async API or call tool functions from a top-level synchronous context."
    )


def guarded_tool(wall: Any, tool_name: str | None = None):
    """
    Decorator for CrewAI tool functions.

    Usage::

        @guarded_tool(wall)
        def search_web(query: str) -> str:
            ...
    """
    def decorator(fn: Callable) -> Callable:
        name = tool_name or fn.__name__

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            ctx = get_current_context() or RunContext()

            # Build args dict for validation
            import inspect
            sig = inspect.signature(fn)
            bound = sig.bind(*args, **kwargs)
            bound.apply_defaults()
            args_dict = dict(bound.arguments)

            try:
                checked_args = _run_sync(wall.check_tool_call(name, args_dict, ctx))
            except InterceptorError as e:
                logger.error("CrewAI tool '%s' blocked: %s", name, e)
                return f"[BLOCKED by AgentWall: {e}]"

            get_bus().publish_sync(AgentWallEvent(
                event_type=EventType.TOOL_CALL,
                agent_id=ctx.agent_id,
                run_id=ctx.run_id,
                payload={"tool": name},
            ))

            result = fn(*args, **kwargs)

            try:
                result = _run_sync(wall.audit_tool_result(name, result, ctx))
            except InterceptorError as e:
                logger.error("CrewAI tool '%s' result blocked: %s", name, e)
                return f"[RESULT BLOCKED by AgentWall: {e}]"

            return result

        return wrapper
    return decorator


class CrewAIWall:
    """
    Wraps a CrewAI Crew with AgentWall protection.

    Usage::

        from crewai import Crew
        from agentwall.integrations.crewai_wall import CrewAIWall

        crew = Crew(agents=[...], tasks=[...])
        protected = CrewAIWall(wall).wrap(crew)
        result = protected.kickoff(inputs={"topic": "AI security"})
    """

    def __init__(self, wall: Any) -> None:
        self._wall = wall

    def wrap(self, crew: Any) -> "ProtectedCrew":
        return ProtectedCrew(crew, self._wall)


class ProtectedCrew:
    def __init__(self, crew: Any, wall: Any) -> None:
        self._crew = crew
        self._wall = wall

    def kickoff(self, inputs: dict | None = None, agent_id: str = "crewai-crew") -> Any:
        async def _run():
            async with self._wall.guard(agent_id=agent_id) as ctx:
                return self._crew.kickoff(inputs=inputs)

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(_run())
        raise RuntimeError(
            "ProtectedCrew.kickoff cannot be used inside an active event loop. "
            "Use akickoff() when already asynchronous."
        )

    async def akickoff(self, inputs: dict | None = None, agent_id: str = "crewai-crew") -> Any:
        async with self._wall.guard(agent_id=agent_id) as ctx:
            if hasattr(self._crew, "akickoff"):
                return await self._crew.akickoff(inputs=inputs)
            return self._crew.kickoff(inputs=inputs)
