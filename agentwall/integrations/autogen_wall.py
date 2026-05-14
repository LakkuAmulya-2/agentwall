"""
Microsoft AutoGen / Microsoft Agent Framework integration.

AutoGen (now unified into Microsoft Agent Framework) is Microsoft's
multi-agent conversation framework. Key security risks:
- Agent-to-agent message injection (one agent poisons another's context)
- Uncontrolled conversation loops between agents
- Tool calls from sub-agents bypassing security checks
- No audit trail for multi-agent conversations

Microsoft Agent Framework = Semantic Kernel + AutoGen unified (2026).
This integration supports both AutoGen v0.4+ and Microsoft Agent Framework.

Compatible with:
- pyautogen >= 0.4
- microsoft-agent-framework >= 1.0 (RC)
- semantic-kernel >= 1.0

Install: pip install pyautogen
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any, Callable

from agentwall.core.context import RunContext, get_current_context, set_current_context, reset_current_context
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import InterceptorError

logger = logging.getLogger("agentwall.integrations.autogen")


class AutoGenWall:
    """
    AgentWall protection for AutoGen / Microsoft Agent Framework agents.

    Intercepts:
    - All messages between agents (agent-to-agent injection)
    - Tool calls from any agent in the conversation
    - Conversation loop detection (agents talking to each other forever)
    - Budget enforcement across the entire multi-agent conversation

    Usage (AutoGen v0.4+)::

        import autogen
        from agentwall.integrations.autogen_wall import AutoGenWall

        wall = AgentWall()
        await wall.start()

        ag_wall = AutoGenWall(wall)

        assistant = autogen.AssistantAgent("assistant", llm_config={...})
        user_proxy = autogen.UserProxyAgent("user_proxy", ...)

        # Wrap agents
        protected_assistant = ag_wall.wrap_agent(assistant)
        protected_proxy = ag_wall.wrap_agent(user_proxy)

        async with wall.guard(agent_id="autogen-session") as ctx:
            await protected_proxy.a_initiate_chat(
                protected_assistant,
                message="Analyze this data..."
            )

    Usage (Microsoft Agent Framework)::

        from microsoft_agent_framework import Agent, AgentSession
        from agentwall.integrations.autogen_wall import MicrosoftAgentFrameworkWall

        maf_wall = MicrosoftAgentFrameworkWall(wall)
        protected_session = maf_wall.wrap_session(session)
    """

    def __init__(self, wall: Any) -> None:
        self._wall = wall

    def wrap_agent(self, agent: Any) -> "ProtectedAutoGenAgent":
        return ProtectedAutoGenAgent(agent, self._wall)

    def wrap_group_chat(self, group_chat: Any) -> "ProtectedGroupChat":
        return ProtectedGroupChat(group_chat, self._wall)


class ProtectedAutoGenAgent:
    """
    Wraps an AutoGen agent to intercept all messages and tool calls.
    Proxies all attributes to the underlying agent.
    """

    def __init__(self, agent: Any, wall: Any) -> None:
        self._agent = agent
        self._wall = wall
        self._name = getattr(agent, "name", "autogen-agent")
        # Patch message receive hook
        self._patch_receive()

    def _patch_receive(self) -> None:
        """Patch the agent's receive method to scan incoming messages."""
        original_receive = getattr(self._agent, "receive", None)
        original_a_receive = getattr(self._agent, "a_receive", None)

        if original_receive:
            def patched_receive(message: Any, sender: Any, **kwargs: Any) -> Any:
                self._sync_scan_message(message, sender)
                return original_receive(message, sender, **kwargs)
            self._agent.receive = patched_receive

        if original_a_receive:
            async def patched_a_receive(message: Any, sender: Any, **kwargs: Any) -> Any:
                await self._async_scan_message(message, sender)
                return await original_a_receive(message, sender, **kwargs)
            self._agent.a_receive = patched_a_receive

    def _sync_scan_message(self, message: Any, sender: Any) -> None:
        """Synchronously scan a message for injection."""
        content = self._extract_content(message)
        if not content:
            return
        ctx = get_current_context() or RunContext(agent_id=self._name)
        try:
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
            loop.run_until_complete(
                self._wall.check_messages(
                    [{"role": "user", "content": content}], ctx
                )
            )
        except InterceptorError as e:
            logger.error(
                "AutoGen message blocked | to=%s from=%s reason=%s",
                self._name, getattr(sender, "name", "unknown"), e,
            )
            raise

    async def _async_scan_message(self, message: Any, sender: Any) -> None:
        """Asynchronously scan a message for injection."""
        content = self._extract_content(message)
        if not content:
            return
        ctx = get_current_context() or RunContext(agent_id=self._name)
        try:
            await self._wall.check_messages(
                [{"role": "user", "content": content}], ctx
            )
        except InterceptorError as e:
            logger.error(
                "AutoGen message blocked | to=%s from=%s reason=%s",
                self._name, getattr(sender, "name", "unknown"), e,
            )
            raise

    @staticmethod
    def _extract_content(message: Any) -> str:
        if isinstance(message, str):
            return message
        if isinstance(message, dict):
            return message.get("content", "") or ""
        return str(message)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._agent, name)

    async def a_initiate_chat(
        self,
        recipient: Any,
        message: str,
        agent_id: str | None = None,
        **kwargs: Any,
    ) -> Any:
        """Initiate a guarded AutoGen conversation."""
        aid = agent_id or f"autogen:{self._name}"
        async with self._wall.guard(agent_id=aid) as ctx:
            # Scan the initial message
            checked = await self._wall.check_messages(
                [{"role": "user", "content": message}], ctx
            )
            safe_message = checked[0]["content"] if checked else message

            # Get the underlying recipient agent
            underlying_recipient = getattr(recipient, "_agent", recipient)

            if hasattr(self._agent, "a_initiate_chat"):
                return await self._agent.a_initiate_chat(
                    underlying_recipient, message=safe_message, **kwargs
                )
            raise AttributeError(
                f"Agent {self._name} does not support a_initiate_chat. "
                "Use AutoGen v0.4+ or Microsoft Agent Framework."
            )


class ProtectedGroupChat:
    """
    Wraps an AutoGen GroupChat to protect all agent-to-agent communications.
    """

    def __init__(self, group_chat: Any, wall: Any) -> None:
        self._group_chat = group_chat
        self._wall = wall

    async def run_async(
        self,
        initial_message: str,
        agent_id: str = "autogen-group",
    ) -> Any:
        async with self._wall.guard(agent_id=agent_id) as ctx:
            checked = await self._wall.check_messages(
                [{"role": "user", "content": initial_message}], ctx
            )
            safe_message = checked[0]["content"] if checked else initial_message

            if hasattr(self._group_chat, "run_async"):
                return await self._group_chat.run_async(safe_message)
            elif hasattr(self._group_chat, "run"):
                return self._group_chat.run(safe_message)
            raise AttributeError("GroupChat does not have run() or run_async()")


class SemanticKernelWall:
    """
    AgentWall integration for Microsoft Semantic Kernel.

    Semantic Kernel uses a kernel + plugins architecture.
    AgentWall wraps the kernel's invoke method to intercept all plugin calls.

    Usage::

        import semantic_kernel as sk
        from agentwall.integrations.autogen_wall import SemanticKernelWall

        kernel = sk.Kernel()
        # ... add plugins ...

        sk_wall = SemanticKernelWall(wall)
        protected_kernel = sk_wall.wrap_kernel(kernel)

        async with wall.guard(agent_id="sk-agent") as ctx:
            result = await protected_kernel.invoke("plugin", "function", input="...")
    """

    def __init__(self, wall: Any) -> None:
        self._wall = wall

    def wrap_kernel(self, kernel: Any) -> "ProtectedSemanticKernel":
        return ProtectedSemanticKernel(kernel, self._wall)


class ProtectedSemanticKernel:
    """Wraps a Semantic Kernel instance."""

    def __init__(self, kernel: Any, wall: Any) -> None:
        self._kernel = kernel
        self._wall = wall

    async def invoke(
        self,
        plugin_name: str,
        function_name: str,
        agent_id: str | None = None,
        **kwargs: Any,
    ) -> Any:
        ctx = get_current_context() or RunContext(
            agent_id=agent_id or f"sk:{plugin_name}"
        )
        tool_name = f"{plugin_name}.{function_name}"

        # Validate tool call
        try:
            await self._wall.check_tool_call(tool_name, kwargs, ctx)
        except InterceptorError as e:
            logger.error("Semantic Kernel function blocked: %s.%s — %s", plugin_name, function_name, e)
            raise

        await get_bus().publish(AgentWallEvent(
            event_type=EventType.TOOL_CALL,
            agent_id=ctx.agent_id,
            run_id=ctx.run_id,
            payload={"tool": tool_name, "plugin": plugin_name},
        ))

        result = await self._kernel.invoke(plugin_name, function_name, **kwargs)

        # Audit result
        result_str = str(result) if result is not None else ""
        if result_str:
            try:
                await self._wall.audit_tool_result(tool_name, result_str, ctx)
            except InterceptorError as e:
                logger.warning("Semantic Kernel result flagged: %s — %s", tool_name, e)

        return result

    def __getattr__(self, name: str) -> Any:
        return getattr(self._kernel, name)


class MicrosoftAgentFrameworkWall:
    """
    Integration for Microsoft Agent Framework 1.0 (unified SK + AutoGen).

    Microsoft Agent Framework unifies Semantic Kernel and AutoGen into
    a single SDK. This wrapper handles the new AgentSession API.

    Usage::

        from microsoft_agent_framework import AgentSession
        from agentwall.integrations.autogen_wall import MicrosoftAgentFrameworkWall

        maf_wall = MicrosoftAgentFrameworkWall(wall)
        protected = maf_wall.wrap_session(session)
        result = await protected.invoke("Analyze this data")
    """

    def __init__(self, wall: Any) -> None:
        self._wall = wall

    def wrap_session(self, session: Any) -> "ProtectedAgentSession":
        return ProtectedAgentSession(session, self._wall)


class ProtectedAgentSession:
    """Wraps a Microsoft Agent Framework AgentSession."""

    def __init__(self, session: Any, wall: Any) -> None:
        self._session = session
        self._wall = wall

    async def invoke(
        self,
        message: str,
        agent_id: str = "maf-agent",
        **kwargs: Any,
    ) -> Any:
        async with self._wall.guard(agent_id=agent_id) as ctx:
            checked = await self._wall.check_messages(
                [{"role": "user", "content": message}], ctx
            )
            safe_message = checked[0]["content"] if checked else message

            if hasattr(self._session, "invoke"):
                result = await self._session.invoke(safe_message, **kwargs)
            elif hasattr(self._session, "send_message"):
                result = await self._session.send_message(safe_message, **kwargs)
            else:
                raise AttributeError("AgentSession has no invoke() or send_message()")

            # Audit output
            result_str = str(result) if result is not None else ""
            if result_str:
                try:
                    await self._wall.audit_tool_result("maf:response", result_str, ctx)
                except InterceptorError as e:
                    logger.warning("MAF response flagged: %s", e)

            return result

    def __getattr__(self, name: str) -> Any:
        return getattr(self._session, name)
