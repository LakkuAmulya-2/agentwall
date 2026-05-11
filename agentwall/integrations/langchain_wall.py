"""
LangChain integration.

Drop-in callback handler + tool wrapper.
Works with LangChain >= 0.2 (LCEL, AgentExecutor, and new agents).
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any, Union
from uuid import UUID

from agentwall.core.context import RunContext, get_current_context
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import InterceptorChain, InterceptorError

logger = logging.getLogger("agentwall.integrations.langchain")


class AgentWallCallbackHandler:
    """
    LangChain BaseCallbackHandler implementation.

    Usage::

        from agentwall.integrations.langchain_wall import AgentWallCallbackHandler
        handler = AgentWallCallbackHandler(wall)
        agent.invoke(input, config={"callbacks": [handler]})
    """

    raise_error = True

    def __init__(self, wall: Any) -> None:
        self._wall = wall
        self._chain = wall.chain
        self._bus = wall.bus

    # ------------------------------------------------------------------
    # LLM hooks
    # ------------------------------------------------------------------

    def on_llm_start(self, serialized: dict, prompts: list[str], **kwargs: Any) -> None:
        ctx = get_current_context()
        if ctx is None:
            return
        # Synchronously run interceptor chain on prompts
        messages = [{"role": "user", "content": p} for p in prompts]
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                asyncio.ensure_future(self._chain.run_before_llm(messages, ctx))
            else:
                loop.run_until_complete(self._chain.run_before_llm(messages, ctx))
        except InterceptorError as e:
            logger.error("LLM blocked by AgentWall: %s", e)
            if self.raise_error:
                raise

    def on_llm_end(self, response: Any, **kwargs: Any) -> None:
        ctx = get_current_context()
        if ctx is None:
            return
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                asyncio.ensure_future(self._chain.run_after_llm(response, ctx))
        except Exception:
            pass

    def on_llm_error(self, error: Exception, **kwargs: Any) -> None:
        ctx = get_current_context()
        if ctx:
            get_bus().publish_sync(AgentWallEvent(
                event_type=EventType.ANOMALY_DETECTED,
                agent_id=ctx.agent_id,
                run_id=ctx.run_id,
                severity="warning",
                payload={"error": str(error), "source": "llm"},
            ))

    # ------------------------------------------------------------------
    # Tool hooks
    # ------------------------------------------------------------------

    def on_tool_start(self, serialized: dict, input_str: str, **kwargs: Any) -> None:
        ctx = get_current_context()
        if ctx is None:
            return
        tool_name = serialized.get("name", "unknown")
        args = {"input": input_str}
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                asyncio.ensure_future(self._chain.run_before_tool(tool_name, args, ctx))
            else:
                loop.run_until_complete(self._chain.run_before_tool(tool_name, args, ctx))
        except InterceptorError as e:
            logger.error("Tool blocked by AgentWall: %s", e)
            if self.raise_error:
                raise

    def on_tool_end(self, output: str, **kwargs: Any) -> None:
        ctx = get_current_context()
        if ctx is None:
            return
        tool_name = kwargs.get("name", "unknown")
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                asyncio.ensure_future(self._chain.run_after_tool(tool_name, output, ctx))
        except Exception:
            pass

    def on_tool_error(self, error: Exception, **kwargs: Any) -> None:
        ctx = get_current_context()
        if ctx:
            get_bus().publish_sync(AgentWallEvent(
                event_type=EventType.ANOMALY_DETECTED,
                agent_id=ctx.agent_id,
                run_id=ctx.run_id,
                severity="warning",
                payload={"error": str(error), "source": "tool"},
            ))

    # ------------------------------------------------------------------
    # Chain hooks
    # ------------------------------------------------------------------

    def on_chain_start(self, serialized: dict, inputs: dict, **kwargs: Any) -> None:
        ctx = get_current_context()
        if ctx:
            get_bus().publish_sync(AgentWallEvent(
                event_type=EventType.STEP_START,
                agent_id=ctx.agent_id,
                run_id=ctx.run_id,
                payload={"chain": serialized.get("name", "unknown")},
            ))

    def on_chain_end(self, outputs: dict, **kwargs: Any) -> None:
        ctx = get_current_context()
        if ctx:
            get_bus().publish_sync(AgentWallEvent(
                event_type=EventType.STEP_END,
                agent_id=ctx.agent_id,
                run_id=ctx.run_id,
                payload={},
            ))

    def on_agent_action(self, action: Any, **kwargs: Any) -> None:
        ctx = get_current_context()
        if ctx:
            get_bus().publish_sync(AgentWallEvent(
                event_type=EventType.TOOL_CALL,
                agent_id=ctx.agent_id,
                run_id=ctx.run_id,
                payload={"tool": getattr(action, "tool", "unknown")},
            ))
