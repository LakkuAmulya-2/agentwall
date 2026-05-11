"""
OpenAI / Responses API integration.

Wraps the OpenAI client to intercept every chat.completions.create call
and every tool (function) invocation — with zero changes to agent code.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from agentwall.core.context import RunContext, get_current_context
from agentwall.core.interceptor import InterceptorError

logger = logging.getLogger("agentwall.integrations.openai")


class GuardedOpenAI:
    """
    Wraps openai.OpenAI (sync) or openai.AsyncOpenAI (async).

    Usage::

        import openai
        from agentwall.integrations.openai_wall import GuardedOpenAI

        client = GuardedOpenAI(openai.AsyncOpenAI(), wall)
        response = await client.chat.completions.create(
            model="gpt-4o", messages=[...]
        )
    """

    def __init__(self, client: Any, wall: Any) -> None:
        self._client = client
        self._wall = wall
        self.chat = _GuardedChat(client.chat, wall)


class _GuardedChat:
    def __init__(self, chat: Any, wall: Any) -> None:
        self._chat = chat
        self._wall = wall
        self.completions = _GuardedCompletions(chat.completions, wall)


class _GuardedCompletions:
    def __init__(self, completions: Any, wall: Any) -> None:
        self._completions = completions
        self._wall = wall

    async def create(self, messages: list[dict], **kwargs: Any) -> Any:
        ctx = get_current_context() or RunContext()

        # Pre-flight: scan messages
        try:
            messages = await self._wall.check_messages(messages, ctx)
        except InterceptorError as e:
            logger.error("OpenAI call blocked pre-send: %s", e)
            raise

        response = await self._completions.create(messages=messages, **kwargs)

        # Post-flight: scan response + extract tokens
        response = await self._wall.chain.run_after_llm(response, ctx)

        # Handle tool calls in response
        if hasattr(response, "choices"):
            for choice in response.choices:
                if hasattr(choice, "message") and hasattr(choice.message, "tool_calls"):
                    for tc in (choice.message.tool_calls or []):
                        tool_name = tc.function.name
                        import json
                        try:
                            args = json.loads(tc.function.arguments or "{}")
                        except Exception:
                            args = {}
                        try:
                            await self._wall.check_tool_call(tool_name, args, ctx)
                        except InterceptorError as e:
                            logger.error("Tool call blocked: %s: %s", tool_name, e)
                            raise

        return response


def patch_openai(client: Any, wall: Any) -> Any:
    """
    Monkey-patch an existing OpenAI client in-place.
    Less intrusive alternative to GuardedOpenAI wrapper.
    """
    original_create = client.chat.completions.create

    async def patched_create(messages: list[dict], **kwargs: Any) -> Any:
        ctx = get_current_context() or RunContext()
        messages = await wall.check_messages(messages, ctx)
        response = await original_create(messages=messages, **kwargs)
        return await wall.chain.run_after_llm(response, ctx)

    client.chat.completions.create = patched_create
    logger.info("OpenAI client patched with AgentWall")
    return client
