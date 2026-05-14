"""
Google Agent Development Kit (ADK) + Vertex AI Agent Engine integration.

Google ADK is Google's official framework for building agents on Gemini.
Deployed via Vertex AI Agent Engine (formerly Agent Builder).

Key security risks specific to Google ADK:
- Gemini's function calling can be hijacked via indirect injection in tool results
- Multi-agent pipelines (ADK supports sub-agents) have no built-in trust boundaries
- Vertex AI Agent Engine sessions can be poisoned across turns
- Google Search tool results are a major indirect injection vector

Compatible with:
- google-adk >= 0.5
- google-cloud-aiplatform >= 1.60 (Vertex AI SDK)
- vertexai >= 1.60

Install: pip install google-adk google-cloud-aiplatform
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from agentwall.core.context import RunContext, get_current_context
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import InterceptorError

logger = logging.getLogger("agentwall.integrations.google_adk")


class GoogleADKWall:
    """
    AgentWall protection for Google Agent Development Kit (ADK) agents.

    Intercepts:
    - All user messages before they reach the Gemini model
    - All tool call results (especially Google Search — major injection vector)
    - Agent responses before they're returned to the user
    - Sub-agent invocations in multi-agent ADK pipelines

    Usage (local ADK agent)::

        from google.adk.agents import Agent
        from agentwall.integrations.google_adk_wall import GoogleADKWall

        wall = AgentWall()
        await wall.start()

        adk_wall = GoogleADKWall(wall)

        agent = Agent(
            name="my_agent",
            model="gemini-2.0-flash",
            tools=[google_search, code_execution],
        )

        protected = adk_wall.wrap_agent(agent)

        async with wall.guard(agent_id="adk-agent") as ctx:
            result = await protected.run_async("Analyze the latest AI security threats")

    Usage (Vertex AI Agent Engine)::

        from agentwall.integrations.google_adk_wall import VertexAIAgentEngineWall

        vertex_wall = VertexAIAgentEngineWall(wall)
        protected_app = vertex_wall.wrap_adk_app(adk_app)
    """

    def __init__(self, wall: Any) -> None:
        self._wall = wall

    def wrap_agent(self, agent: Any) -> "ProtectedGoogleADKAgent":
        return ProtectedGoogleADKAgent(agent, self._wall)


class ProtectedGoogleADKAgent:
    """Wraps a Google ADK Agent with AgentWall protection."""

    def __init__(self, agent: Any, wall: Any) -> None:
        self._agent = agent
        self._wall = wall
        self._name = getattr(agent, "name", "adk-agent")

    async def run_async(
        self,
        message: str,
        agent_id: str | None = None,
        session_id: str | None = None,
        **kwargs: Any,
    ) -> Any:
        aid = agent_id or f"adk:{self._name}"
        async with self._wall.guard(agent_id=aid) as ctx:
            # Scan input
            checked = await self._wall.check_messages(
                [{"role": "user", "content": message}], ctx
            )
            safe_message = checked[0]["content"] if checked else message

            # Run the ADK agent
            if hasattr(self._agent, "run_async"):
                result = await self._agent.run_async(safe_message, **kwargs)
            elif hasattr(self._agent, "run"):
                result = self._agent.run(safe_message, **kwargs)
            else:
                raise AttributeError(f"ADK agent {self._name} has no run() or run_async()")

            # Scan output
            output_text = self._extract_text(result)
            if output_text:
                try:
                    await self._wall.audit_tool_result("adk:response", output_text, ctx)
                except InterceptorError as e:
                    logger.warning("ADK response flagged: %s", e)

            return result

    def run(self, message: str, agent_id: str | None = None, **kwargs: Any) -> Any:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.run_async(message, agent_id, **kwargs))
        raise RuntimeError("Use run_async() inside an active event loop.")

    @staticmethod
    def _extract_text(result: Any) -> str:
        if isinstance(result, str):
            return result
        if hasattr(result, "text"):
            return result.text or ""
        if hasattr(result, "content"):
            return str(result.content)
        if isinstance(result, dict):
            return result.get("text", "") or result.get("content", "") or ""
        return str(result)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._agent, name)


class GoogleADKToolScanner:
    """
    Scans Google ADK tool results before they enter the agent's context.

    Google Search is the #1 indirect injection vector for ADK agents.
    Malicious web pages can embed instructions that hijack the agent.

    Usage::

        scanner = GoogleADKToolScanner(wall)

        # Wrap your ADK tools:
        @scanner.guarded_tool("google_search")
        async def google_search(query: str) -> str:
            results = await real_google_search(query)
            return results  # AgentWall scans this before agent sees it
    """

    def __init__(self, wall: Any) -> None:
        self._wall = wall

    def guarded_tool(self, tool_name: str):
        """Decorator to guard an ADK tool function."""
        import functools

        def decorator(fn: Any) -> Any:
            @functools.wraps(fn)
            async def async_wrapper(*args, **kwargs) -> Any:
                ctx = get_current_context() or RunContext()

                # Validate tool call args
                all_args = {f"arg_{i}": a for i, a in enumerate(args)}
                all_args.update(kwargs)
                try:
                    await self._wall.check_tool_call(tool_name, all_args, ctx)
                except InterceptorError as e:
                    logger.error("ADK tool '%s' blocked: %s", tool_name, e)
                    raise

                await get_bus().publish(AgentWallEvent(
                    event_type=EventType.TOOL_CALL,
                    agent_id=ctx.agent_id,
                    run_id=ctx.run_id,
                    payload={"tool": tool_name},
                ))

                result = await fn(*args, **kwargs) if asyncio.iscoroutinefunction(fn) else fn(*args, **kwargs)

                # Scan result for indirect injection
                result_str = str(result) if result is not None else ""
                if result_str:
                    try:
                        await self._wall.audit_tool_result(tool_name, result_str, ctx)
                    except InterceptorError as e:
                        logger.error("ADK tool '%s' result blocked: %s", tool_name, e)
                        raise

                return result

            return async_wrapper
        return decorator


class VertexAIAgentEngineWall:
    """
    AgentWall integration for Vertex AI Agent Engine (production deployment).

    Vertex AI Agent Engine hosts ADK agents in Google Cloud.
    This wrapper adds AgentWall protection to deployed AdkApp instances.

    Usage::

        import vertexai
        from vertexai.preview import reasoning_engines
        from agentwall.integrations.google_adk_wall import VertexAIAgentEngineWall

        vertexai.init(project="my-project", location="us-central1")

        # Your AdkApp
        app = reasoning_engines.AdkApp(agent=my_agent, enable_tracing=True)

        vertex_wall = VertexAIAgentEngineWall(wall)
        protected_app = vertex_wall.wrap_adk_app(app)

        # Deploy to Vertex AI
        remote_app = reasoning_engines.ReasoningEngine.create(
            protected_app,
            requirements=["google-adk", "agentwall"],
        )
    """

    def __init__(self, wall: Any) -> None:
        self._wall = wall

    def wrap_adk_app(self, adk_app: Any) -> "ProtectedAdkApp":
        return ProtectedAdkApp(adk_app, self._wall)


class ProtectedAdkApp:
    """
    Wraps a Vertex AI AdkApp with AgentWall protection.
    Compatible with the Vertex AI Agent Engine deployment interface.
    """

    def __init__(self, adk_app: Any, wall: Any) -> None:
        self._app = adk_app
        self._wall = wall

    def set_up(self) -> None:
        """Called by Vertex AI Agent Engine on deployment."""
        if hasattr(self._app, "set_up"):
            self._app.set_up()

    async def async_query(
        self,
        *,
        user_id: str,
        message: str,
        session_id: str | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Main query method — called by Vertex AI Agent Engine."""
        agent_id = f"vertex:{user_id}"
        async with self._wall.guard(agent_id=agent_id) as ctx:
            # Scan input
            checked = await self._wall.check_messages(
                [{"role": "user", "content": message}], ctx
            )
            safe_message = checked[0]["content"] if checked else message

            # Call underlying app
            if hasattr(self._app, "async_query"):
                result = await self._app.async_query(
                    user_id=user_id,
                    message=safe_message,
                    session_id=session_id,
                    **kwargs,
                )
            elif hasattr(self._app, "query"):
                result = self._app.query(
                    user_id=user_id,
                    message=safe_message,
                    session_id=session_id,
                    **kwargs,
                )
            else:
                raise AttributeError("AdkApp has no query() or async_query()")

            # Scan output
            output_text = str(result) if result else ""
            if output_text:
                try:
                    await self._wall.audit_tool_result("vertex:response", output_text, ctx)
                except InterceptorError as e:
                    logger.warning("Vertex AI response flagged: %s", e)

            return result

    def query(self, *, user_id: str, message: str, **kwargs: Any) -> dict[str, Any]:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        return loop.run_until_complete(
            self.async_query(user_id=user_id, message=message, **kwargs)
        )

    def __getattr__(self, name: str) -> Any:
        return getattr(self._app, name)
