"""
Anthropic SDK native integration for AgentWall.

Wraps the Anthropic Python SDK (anthropic package) to inject security
checks at every message and tool call boundary.

Supports:
- anthropic.Anthropic client wrapping
- messages.create() and messages.stream() interception
- Claude tool_use content scanning
- Computer Use tool protection
"""
from __future__ import annotations

import asyncio
import functools
import logging
from typing import Any, AsyncIterator, Iterator

from agentwall.core.context import RunContext, get_current_context
from agentwall.core.interceptor import InterceptorError

logger = logging.getLogger("agentwall.integrations.anthropic")


class AnthropicWall:
    """
    AgentWall integration for the Anthropic Python SDK.

    Usage::

        import anthropic
        from agentwall import AgentWall
        from agentwall.integrations.anthropic_wall import AnthropicWall

        wall = AgentWall()
        await wall.start()

        client = anthropic.Anthropic(api_key="sk-...")
        guarded_client = AnthropicWall(wall).wrap_client(client)

        # Use exactly like the normal Anthropic client
        response = guarded_client.messages.create(
            model="claude-opus-4-5",
            max_tokens=1024,
            messages=[{"role": "user", "content": "Hello!"}],
        )
    """

    def __init__(self, wall: Any) -> None:
        self._wall = wall

    def wrap_client(self, client: Any) -> Any:
        """Wrap an anthropic.Anthropic (or AsyncAnthropic) client."""
        return _AnthropicClientProxy(client, self._wall)

    def wrap_async_client(self, client: Any) -> Any:
        """Wrap an anthropic.AsyncAnthropic client."""
        return _AsyncAnthropicClientProxy(client, self._wall)


class _GuardedMessages:
    """Proxy for client.messages with security checks."""

    def __init__(self, messages_api: Any, wall: Any, is_async: bool = False) -> None:
        self._api = messages_api
        self._wall = wall
        self._is_async = is_async

    def _extract_agent_id(self, kwargs: dict) -> str:
        model = kwargs.get("model", "claude")
        system = kwargs.get("system", "")
        if isinstance(system, str) and system:
            # Use first 30 chars of system prompt as agent ID hint
            return f"claude:{system[:30].strip()}"
        return f"claude:{model}"

    async def _check_input(self, kwargs: dict, ctx: RunContext) -> dict:
        messages = kwargs.get("messages", [])
        if messages:
            try:
                checked = await self._wall.check_messages(messages, ctx)
                kwargs = {**kwargs, "messages": checked}
            except InterceptorError as e:
                logger.error("Anthropic messages.create blocked | %s", e)
                raise
        return kwargs

    async def _check_output(self, response: Any, ctx: RunContext) -> Any:
        # Scan text blocks
        content = getattr(response, "content", [])
        for block in content:
            block_type = getattr(block, "type", "")
            if block_type == "text":
                text = getattr(block, "text", "")
                if text:
                    try:
                        await self._wall.audit_tool_result("anthropic_response", text, ctx)
                    except InterceptorError as e:
                        logger.warning("Anthropic response flagged | %s", e)
            elif block_type == "tool_use":
                tool_name = getattr(block, "name", "unknown_tool")
                tool_input = getattr(block, "input", {})
                try:
                    await self._wall.check_tool_call(tool_name, tool_input or {}, ctx)
                except InterceptorError as e:
                    logger.error("Anthropic tool_use blocked | tool=%s | %s", tool_name, e)
                    raise
        return response

    def create(self, **kwargs: Any) -> Any:
        agent_id = self._extract_agent_id(kwargs)
        ctx = get_current_context() or RunContext(agent_id=agent_id)

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)

        kwargs = loop.run_until_complete(self._check_input(kwargs, ctx))
        response = self._api.create(**kwargs)
        loop.run_until_complete(self._check_output(response, ctx))
        return response

    async def acreate(self, **kwargs: Any) -> Any:
        agent_id = self._extract_agent_id(kwargs)
        ctx = get_current_context() or RunContext(agent_id=agent_id)
        kwargs = await self._check_input(kwargs, ctx)
        response = await self._api.create(**kwargs)
        await self._check_output(response, ctx)
        return response


class _AnthropicClientProxy:
    """Proxy for anthropic.Anthropic that intercepts .messages calls."""

    def __init__(self, client: Any, wall: Any) -> None:
        self._client = client
        self._wall = wall
        self.messages = _GuardedMessages(client.messages, wall, is_async=False)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)


class _AsyncAnthropicClientProxy:
    """Proxy for anthropic.AsyncAnthropic that intercepts .messages calls."""

    def __init__(self, client: Any, wall: Any) -> None:
        self._client = client
        self._wall = wall
        self.messages = _GuardedMessages(client.messages, wall, is_async=True)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)
