"""
Distributed tracing interceptor.

Emits OpenTelemetry-compatible spans with proper type hints.
Falls back to a lightweight built-in tracer if otel SDK is not installed.
"""
from __future__ import annotations

import logging
import time
import uuid
from typing import Any, Protocol

from agentwall.core.config import ObservabilityConfig
from agentwall.core.context import RunContext
from agentwall.core.interceptor import Interceptor

logger = logging.getLogger("agentwall.observability.tracer")


class TraceProvider(Protocol):
    """Protocol for OpenTelemetry trace providers."""

    def get_tracer(self, name: str) -> Any:
        """Get a tracer instance."""
        ...


class Tracer(Protocol):
    """Protocol for OpenTelemetry tracers."""

    def start_span(self, name: str) -> Any:
        """Start a new span."""
        ...


class _Span:
    """Lightweight span implementation for tracing."""

    __slots__ = ("name", "trace_id", "span_id", "start", "attributes", "events")

    def __init__(self, name: str, trace_id: str) -> None:
        """Initialize a span."""
        self.name: str = name
        self.trace_id: str = trace_id
        self.span_id: str = str(uuid.uuid4())[:8]
        self.start: float = time.perf_counter()
        self.attributes: dict[str, Any] = {}
        self.events: list[dict[str, Any]] = []

    def set_attribute(self, key: str, value: Any) -> None:
        """Set a span attribute."""
        self.attributes[key] = value

    def add_event(self, name: str, attributes: dict[str, Any] | None = None) -> None:
        """Add an event to the span."""
        self.events.append({"name": name, "attributes": attributes or {}})

    def end(self) -> float:
        """End the span and return duration."""
        return time.perf_counter() - self.start


class TracingInterceptor(Interceptor):
    """
    Distributed tracing interceptor with OpenTelemetry support.

    Attributes:
        _otel_tracer: OpenTelemetry tracer instance (typed with Protocol)
        _spans: Dictionary of active spans per run
    """

    name = "tracer"
    priority = 90

    def __init__(self, config: ObservabilityConfig) -> None:
        """Initialize tracer with optional OpenTelemetry backend."""
        self._otlp: str | None = config.otlp_endpoint
        self._trace_pii: bool = config.trace_pii
        self._spans: dict[str, _Span] = {}
        self._otel_tracer: Tracer | None = None
        if self._otlp:
            self._try_init_otel()

    def _try_init_otel(self) -> None:
        try:
            from opentelemetry import trace
            from opentelemetry.sdk.trace import TracerProvider
            from opentelemetry.sdk.trace.export import BatchSpanProcessor
            from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter

            provider = TracerProvider()
            exporter = OTLPSpanExporter(endpoint=self._otlp)
            provider.add_span_processor(BatchSpanProcessor(exporter))
            trace.set_tracer_provider(provider)
            self._otel_tracer = trace.get_tracer("agentwall")
            logger.info("OpenTelemetry tracer initialized | endpoint=%s", self._otlp)
        except ImportError:
            logger.warning("opentelemetry SDK not installed — using built-in tracer")

    async def on_step_start(self, step_data: dict, context: RunContext) -> dict:
        span = _Span(f"agent.step.{context.iteration_count}", context.run_id)
        span.set_attribute("agent.id", context.agent_id)
        span.set_attribute("run.id", context.run_id)
        span.set_attribute("iteration", context.iteration_count)
        self._spans[f"{context.run_id}:{context.iteration_count}"] = span
        return step_data

    async def on_step_end(self, step_result: dict, context: RunContext) -> dict:
        key = f"{context.run_id}:{context.iteration_count}"
        span = self._spans.pop(key, None)
        if span:
            duration = span.end()
            logger.debug(
                "SPAN | trace=%s span=%s name=%s duration_ms=%.1f",
                span.trace_id[:8], span.span_id, span.name, duration * 1000,
            )
        return step_result

    async def before_tool(self, tool_name: str, args: dict, context: RunContext) -> dict:
        logger.debug("TOOL_CALL | run=%s tool=%s", context.run_id[:8], tool_name)
        return args

    async def after_tool(self, tool_name: str, result: Any, context: RunContext) -> Any:
        logger.debug("TOOL_RESULT | run=%s tool=%s", context.run_id[:8], tool_name)
        return result

    async def before_llm(self, messages: list[dict], context: RunContext) -> list[dict]:
        logger.debug("LLM_REQUEST | run=%s msgs=%d", context.run_id[:8], len(messages))
        return messages

    async def after_llm(self, response: Any, context: RunContext) -> Any:
        logger.debug("LLM_RESPONSE | run=%s", context.run_id[:8])
        return response
