"""
LangGraph integration.

Provides a node wrapper and a graph middleware that injects AgentWall
checks at every node execution boundary.

Works with LangGraph >= 0.2 StateGraph API.
"""
from __future__ import annotations

import asyncio
import functools
import logging
from typing import Any, Callable, TypeVar

from agentwall.core.context import RunContext, get_current_context, reset_current_context, set_current_context
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import InterceptorChain, InterceptorError

logger = logging.getLogger("agentwall.integrations.langgraph")

T = TypeVar("T")


def guarded_node(wall: Any, node_name: str | None = None):
    """
    Decorator that wraps a LangGraph node function with AgentWall checks.

    Usage::

        @guarded_node(wall, node_name="search")
        async def search_node(state: dict) -> dict:
            ...
    """
    def decorator(fn: Callable) -> Callable:
        name = node_name or fn.__name__

        @functools.wraps(fn)
        async def async_wrapper(state: dict, *args, **kwargs) -> dict:
            ctx = get_current_context()
            token = None
            if ctx is None:
                ctx = RunContext()
                token = set_current_context(ctx)

            step_data = {"node": name, "state_keys": list(state.keys())}
            try:
                try:
                    step_data = await wall.chain.run_on_step_start(step_data, ctx)
                except InterceptorError as e:
                    logger.error("Node '%s' blocked pre-check: %s", name, e)
                    raise

                get_bus().publish_sync(AgentWallEvent(
                    event_type=EventType.STEP_START,
                    agent_id=ctx.agent_id,
                    run_id=ctx.run_id,
                    payload={"node": name},
                ))

                try:
                    result = await fn(state, *args, **kwargs)
                except Exception as exc:
                    get_bus().publish_sync(AgentWallEvent(
                        event_type=EventType.ANOMALY_DETECTED,
                        agent_id=ctx.agent_id,
                        run_id=ctx.run_id,
                        severity="warning",
                        payload={"node": name, "error": str(exc)},
                    ))
                    raise

                step_result = {"result": result}
                step_result = await wall.chain.run_on_step_end(step_result, ctx)

                get_bus().publish_sync(AgentWallEvent(
                    event_type=EventType.STEP_END,
                    agent_id=ctx.agent_id,
                    run_id=ctx.run_id,
                    payload={"node": name},
                ))

                return step_result["result"]
            finally:
                if token is not None:
                    reset_current_context(token)

        @functools.wraps(fn)
        def sync_wrapper(state: dict, *args, **kwargs) -> dict:
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                return asyncio.run(async_wrapper(state, *args, **kwargs))
            raise RuntimeError(
                "LangGraph sync wrapper cannot be used inside an active event loop. "
                "Use the async guarded node or graph API instead."
            )

        return async_wrapper if asyncio.iscoroutinefunction(fn) else sync_wrapper

    return decorator


class LangGraphWall:
    """
    Wraps an entire LangGraph StateGraph with AgentWall protection.

    Usage::

        from langgraph.graph import StateGraph
        from agentwall.integrations.langgraph_wall import LangGraphWall

        builder = StateGraph(MyState)
        # ... add nodes ...

        lg_wall = LangGraphWall(wall)
        protected_graph = lg_wall.wrap(builder.compile())
        result = await protected_graph.ainvoke(input, agent_id="my-agent")
    """

    def __init__(self, wall: Any) -> None:
        self._wall = wall

    def wrap(self, graph: Any) -> "ProtectedGraph":
        return ProtectedGraph(graph, self._wall)


class ProtectedGraph:
    def __init__(self, graph: Any, wall: Any) -> None:
        self._graph = graph
        self._wall = wall

    async def ainvoke(self, input: dict, agent_id: str = "langgraph-agent", **kwargs) -> Any:
        async with self._wall.guard(agent_id=agent_id) as ctx:
            # Validate the initial input messages if present
            if "messages" in input:
                input = {**input, "messages": await self._wall.check_messages(input["messages"], ctx)}
            return await self._graph.ainvoke(input, **kwargs)

    def invoke(self, input: dict, agent_id: str = "langgraph-agent", **kwargs) -> Any:
        try:
            asyncio.get_running_loop()
            raise RuntimeError(
                "ProtectedGraph.invoke() cannot be called from within a running event loop. "
                "Use await protected_graph.ainvoke() instead."
            )
        except RuntimeError as exc:
            if "cannot be called" in str(exc):
                raise
            # No running loop — safe to use asyncio.run()
            return asyncio.run(self.ainvoke(input, agent_id, **kwargs))
