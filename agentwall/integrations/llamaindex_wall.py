"""
LlamaIndex integration for AgentWall.

Wraps LlamaIndex agents, query engines, and tools to inject
AgentWall security checks at every query and retrieval boundary.

Supports:
- AgentRunner / ReActAgent wrapping
- QueryEngine security scanning
- Tool security decoration
- RAG pipeline protection (integrates with RAGGuard)
"""
from __future__ import annotations

import asyncio
import functools
import logging
from typing import Any, Callable, TypeVar

from agentwall.core.context import RunContext, get_current_context
from agentwall.core.interceptor import InterceptorError

logger = logging.getLogger("agentwall.integrations.llamaindex")

F = TypeVar("F", bound=Callable)


class LlamaIndexWall:
    """
    AgentWall integration for LlamaIndex.

    Usage::

        from llama_index.core.agent import ReActAgent
        from llama_index.core.tools import FunctionTool
        from agentwall import AgentWall
        from agentwall.integrations.llamaindex_wall import LlamaIndexWall

        wall = AgentWall()
        await wall.start()

        li_wall = LlamaIndexWall(wall)

        # Wrap an agent
        agent = ReActAgent.from_tools([...])
        guarded_agent = li_wall.wrap_agent(agent, agent_id="research-agent")

        response = await guarded_agent.achat("Tell me about X")
    """

    def __init__(self, wall: Any) -> None:
        self._wall = wall

    def wrap_agent(self, agent: Any, agent_id: str = "llamaindex_agent") -> Any:
        """Wrap a LlamaIndex agent with AgentWall guards."""
        return _LlamaIndexAgentProxy(agent, self._wall, agent_id)

    def wrap_query_engine(self, engine: Any, engine_name: str = "query_engine") -> Any:
        """Wrap a LlamaIndex QueryEngine with RAG security scanning."""
        return _LlamaIndexQueryEngineProxy(engine, self._wall, engine_name)

    def guarded_function_tool(self, func: F, name: str | None = None) -> F:
        """
        Wrap a function for use as a LlamaIndex FunctionTool with AgentWall checks.

        Usage::

            def search_web(query: str) -> str:
                ...

            guarded_search = li_wall.guarded_function_tool(search_web)
            tool = FunctionTool.from_defaults(fn=guarded_search)
        """
        tool_name = name or func.__name__

        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            ctx = get_current_context() or RunContext(agent_id="llamaindex")
            try:
                await self._wall.check_tool_call(tool_name, kwargs, ctx)
            except InterceptorError as e:
                logger.error("LlamaIndex tool blocked | %s | %s", tool_name, e)
                raise
            result = await func(*args, **kwargs)
            try:
                result = await self._wall.audit_tool_result(tool_name, result, ctx)
            except InterceptorError as e:
                logger.warning("LlamaIndex tool result flagged | %s | %s", tool_name, e)
            return result

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            ctx = get_current_context() or RunContext(agent_id="llamaindex")
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
            try:
                loop.run_until_complete(self._wall.check_tool_call(tool_name, kwargs, ctx))
            except InterceptorError as e:
                logger.error("LlamaIndex tool blocked | %s | %s", tool_name, e)
                raise
            result = func(*args, **kwargs)
            return result

        if asyncio.iscoroutinefunction(func):
            return async_wrapper  # type: ignore[return-value]
        return sync_wrapper  # type: ignore[return-value]


class _LlamaIndexAgentProxy:
    """Proxy wrapping a LlamaIndex agent with AgentWall checks."""

    def __init__(self, agent: Any, wall: Any, agent_id: str) -> None:
        self._agent = agent
        self._wall = wall
        self._agent_id = agent_id

    async def achat(self, message: str, **kwargs: Any) -> Any:
        async with self._wall.guard(agent_id=self._agent_id) as ctx:
            try:
                await self._wall.check_messages([{"role": "user", "content": message}], ctx)
            except InterceptorError as e:
                logger.error("LlamaIndex achat blocked | %s | %s", self._agent_id, e)
                raise
            response = await self._agent.achat(message, **kwargs)
            resp_str = str(getattr(response, "response", response))
            try:
                await self._wall.audit_tool_result("llm_response", resp_str, ctx)
            except InterceptorError as e:
                logger.warning("LlamaIndex response flagged | %s", e)
            return response

    def chat(self, message: str, **kwargs: Any) -> Any:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        return loop.run_until_complete(self.achat(message, **kwargs))

    async def aquery(self, query: str, **kwargs: Any) -> Any:
        return await self.achat(query, **kwargs)

    def query(self, query: str, **kwargs: Any) -> Any:
        return self.chat(query, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._agent, name)


class _LlamaIndexQueryEngineProxy:
    """Proxy wrapping a LlamaIndex QueryEngine with RAG security scanning."""

    def __init__(self, engine: Any, wall: Any, name: str) -> None:
        self._engine = engine
        self._wall = wall
        self._name = name

    async def aquery(self, query: str, **kwargs: Any) -> Any:
        async with self._wall.guard(agent_id=f"query_engine:{self._name}") as ctx:
            try:
                await self._wall.check_messages([{"role": "user", "content": query}], ctx)
            except InterceptorError as e:
                logger.error("LlamaIndex query blocked | %s | %s", self._name, e)
                raise
            response = await self._engine.aquery(query, **kwargs)
            # Scan retrieved nodes for RAG poisoning
            source_nodes = getattr(response, "source_nodes", [])
            for node in source_nodes:
                node_text = getattr(node, "text", "") or getattr(
                    getattr(node, "node", None), "text", ""
                ) or ""
                if node_text:
                    try:
                        await self._wall.audit_tool_result(f"rag:{self._name}", node_text, ctx)
                    except InterceptorError as e:
                        logger.warning("LlamaIndex RAG node flagged | %s", e)
            return response

    def query(self, query_str: str, **kwargs: Any) -> Any:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        return loop.run_until_complete(self.aquery(query_str, **kwargs))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._engine, name)
