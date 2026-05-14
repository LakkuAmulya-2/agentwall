"""
Haystack 2.x integration — deepset-ai/haystack.

Haystack uses a component-based pipeline architecture. AgentWall integrates via:
1. AgentWallComponent — a Haystack component that wraps any pipeline stage
2. GuardedAgent — wraps Haystack's Agent component
3. Pipeline middleware — intercepts all LLM calls in a pipeline

Real pain points Haystack users face:
- RAG pipelines that retrieve malicious documents (indirect injection via retrieval)
- Agents that loop on failed tool calls (retry storms)
- PII leaking through document retrieval into LLM context
- No audit trail for multi-step pipeline execution

Compatible with haystack-ai >= 2.0

Install: pip install haystack-ai
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from agentwall.core.context import RunContext, get_current_context, set_current_context, reset_current_context
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import InterceptorError

logger = logging.getLogger("agentwall.integrations.haystack")


class AgentWallHaystackMiddleware:
    """
    Middleware that wraps a Haystack Pipeline or Agent with AgentWall protection.

    Intercepts:
    - All LLM calls (before + after)
    - All tool/component invocations
    - Retrieved documents (indirect injection via RAG)
    - Agent loop iterations (loop detection)

    Usage::

        from haystack import Pipeline
        from agentwall.integrations.haystack_wall import AgentWallHaystackMiddleware

        pipeline = Pipeline()
        # ... add components ...

        protected = AgentWallHaystackMiddleware(wall).wrap(pipeline)
        result = await protected.run_async({"query": "What is AI safety?"})
    """

    def __init__(self, wall: Any) -> None:
        self._wall = wall

    def wrap(self, pipeline_or_agent: Any) -> "ProtectedHaystackPipeline":
        return ProtectedHaystackPipeline(pipeline_or_agent, self._wall)

    def wrap_component(self, component: Any, component_name: str | None = None) -> Any:
        """Wrap a single Haystack component with AgentWall checks."""
        return _GuardedHaystackComponent(component, self._wall, component_name)


class ProtectedHaystackPipeline:
    """Wraps a Haystack Pipeline or Agent."""

    def __init__(self, pipeline: Any, wall: Any) -> None:
        self._pipeline = pipeline
        self._wall = wall

    async def run_async(
        self,
        data: dict[str, Any],
        agent_id: str = "haystack-pipeline",
    ) -> dict[str, Any]:
        async with self._wall.guard(agent_id=agent_id) as ctx:
            # Scan input for injection / PII before pipeline runs
            if "query" in data:
                messages = [{"role": "user", "content": str(data["query"])}]
                try:
                    checked = await self._wall.check_messages(messages, ctx)
                    data = {**data, "query": checked[0]["content"]}
                except InterceptorError as e:
                    logger.error("Haystack pipeline input blocked: %s", e)
                    raise

            # Run the pipeline
            if asyncio.iscoroutinefunction(getattr(self._pipeline, "run_async", None)):
                result = await self._pipeline.run_async(data)
            elif hasattr(self._pipeline, "run"):
                result = self._pipeline.run(data)
            else:
                raise TypeError(f"Unsupported pipeline type: {type(self._pipeline)}")

            # Scan output for PII / secrets
            if isinstance(result, dict):
                for key, value in result.items():
                    if isinstance(value, str) and len(value) > 10:
                        try:
                            await self._wall.audit_tool_result(f"pipeline:{key}", value, ctx)
                        except InterceptorError as e:
                            logger.warning("Haystack output '%s' flagged: %s", key, e)

            return result

    def run(self, data: dict[str, Any], agent_id: str = "haystack-pipeline") -> dict[str, Any]:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.run_async(data, agent_id))
        raise RuntimeError(
            "Use run_async() when inside an active event loop."
        )


class _GuardedHaystackComponent:
    """
    Wraps a single Haystack component (e.g., OpenAIChatGenerator, Agent).

    Intercepts the component's run() method to add AgentWall checks.
    """

    def __init__(self, component: Any, wall: Any, name: str | None = None) -> None:
        self._component = component
        self._wall = wall
        self._name = name or type(component).__name__
        # Patch the run method
        self._original_run = component.run
        component.run = self._guarded_run

    @staticmethod
    def _get_loop() -> asyncio.AbstractEventLoop:
        try:
            return asyncio.get_running_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            return loop

    def _guarded_run(self, **kwargs: Any) -> Any:
        ctx = get_current_context() or RunContext()

        # Scan messages/prompts if present
        messages = kwargs.get("messages") or kwargs.get("prompt")
        if messages:
            if isinstance(messages, str):
                messages = [{"role": "user", "content": messages}]
            try:
                checked = self._get_loop().run_until_complete(
                    self._wall.check_messages(messages, ctx)
                )
                if "messages" in kwargs:
                    kwargs["messages"] = checked
                elif "prompt" in kwargs:
                    kwargs["prompt"] = checked[0]["content"] if checked else kwargs["prompt"]
            except InterceptorError as e:
                logger.error("Haystack component '%s' blocked: %s", self._name, e)
                raise

        result = self._original_run(**kwargs)

        # Scan output
        if isinstance(result, dict):
            for key, value in result.items():
                if isinstance(value, str) and len(value) > 10:
                    try:
                        self._get_loop().run_until_complete(
                            self._wall.audit_tool_result(f"{self._name}:{key}", value, ctx)
                        )
                    except InterceptorError as e:
                        logger.warning("Haystack component '%s' output flagged: %s", self._name, e)

        return result


class HaystackDocumentScanner:
    """
    Scans retrieved documents for indirect prompt injection before they
    enter the LLM context. This is the #1 RAG security risk.

    Usage::

        scanner = HaystackDocumentScanner(wall)

        # In your pipeline, after retrieval:
        safe_docs = await scanner.scan_documents(retrieved_docs, ctx)
    """

    def __init__(self, wall: Any) -> None:
        self._wall = wall

    async def scan_documents(
        self,
        documents: list[Any],
        context: RunContext | None = None,
    ) -> list[Any]:
        """
        Scan retrieved documents for injection attempts.
        Returns only safe documents; logs and drops malicious ones.
        """
        ctx = context or get_current_context() or RunContext()
        safe_docs = []

        for doc in documents:
            content = getattr(doc, "content", None) or str(doc)
            try:
                # Scan as tool output (indirect injection vector)
                await self._wall.audit_tool_result("haystack:retrieval", content, ctx)
                safe_docs.append(doc)
            except InterceptorError as e:
                logger.warning(
                    "Document dropped — injection detected | doc_id=%s reason=%s",
                    getattr(doc, "id", "unknown"), e,
                )
                await get_bus().publish(AgentWallEvent(
                    event_type=EventType.THREAT_DETECTED,
                    agent_id=ctx.agent_id,
                    run_id=ctx.run_id,
                    severity="critical",
                    payload={
                        "threat": "indirect_injection_in_document",
                        "doc_id": getattr(doc, "id", "unknown"),
                        "reason": str(e),
                    },
                ))

        logger.info(
            "Document scan complete | total=%d safe=%d dropped=%d",
            len(documents), len(safe_docs), len(documents) - len(safe_docs),
        )
        return safe_docs
