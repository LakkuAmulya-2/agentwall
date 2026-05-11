"""
Prometheus-compatible metrics.

Exposes /metrics endpoint via the dashboard or standalone HTTP server.
Falls back to in-memory counters if prometheus_client is not installed.
"""
from __future__ import annotations

import logging
from collections import defaultdict
from typing import Any

from agentwall.core.event_bus import AgentWallEvent, EventType

logger = logging.getLogger("agentwall.observability.metrics")

try:
    from prometheus_client import Counter, Gauge, Histogram, CollectorRegistry, generate_latest

    _registry = CollectorRegistry()

    AGENT_RUNS_TOTAL = Counter(
        "agentwall_agent_runs_total", "Total agent runs", ["agent_id", "status"], registry=_registry
    )
    THREATS_TOTAL = Counter(
        "agentwall_threats_total", "Security threats detected", ["threat_type", "severity"], registry=_registry
    )
    TOOL_CALLS_TOTAL = Counter(
        "agentwall_tool_calls_total", "Tool calls", ["tool_name", "status"], registry=_registry
    )
    TOKENS_USED = Counter(
        "agentwall_tokens_used_total", "LLM tokens consumed", ["agent_id"], registry=_registry
    )
    COST_USD = Counter(
        "agentwall_cost_usd_total", "Estimated cost in USD", ["agent_id"], registry=_registry
    )
    POLICY_VIOLATIONS = Counter(
        "agentwall_policy_violations_total", "Policy violations", ["policy_name"], registry=_registry
    )
    ACTIVE_RUNS = Gauge(
        "agentwall_active_runs", "Currently active agent runs", registry=_registry
    )
    STEP_DURATION = Histogram(
        "agentwall_step_duration_seconds", "Agent step duration",
        buckets=[0.1, 0.5, 1, 5, 10, 30, 60, 120],
        registry=_registry,
    )
    _PROMETHEUS_AVAILABLE = True
except ImportError:
    _PROMETHEUS_AVAILABLE = False
    logger.info("prometheus_client not installed — metrics will use in-memory counters")


class _InMemoryMetrics:
    def __init__(self):
        self.counters: dict[str, float] = defaultdict(float)
        self.gauges: dict[str, float] = defaultdict(float)

    def inc(self, name: str, amount: float = 1, labels: dict | None = None) -> None:
        key = name + (str(sorted((labels or {}).items())))
        self.counters[key] += amount

    def set_gauge(self, name: str, value: float) -> None:
        self.gauges[name] = value

    def to_text(self) -> str:
        lines = []
        for k, v in self.counters.items():
            lines.append(f"{k} {v}")
        for k, v in self.gauges.items():
            lines.append(f"{k} {v}")
        return "\n".join(lines)


_in_memory = _InMemoryMetrics()


def get_metrics_text() -> str:
    if _PROMETHEUS_AVAILABLE:
        return generate_latest(_registry).decode()
    return _in_memory.to_text()


class MetricsHandler:
    async def handle(self, event: AgentWallEvent) -> None:
        try:
            await self._process(event)
        except Exception as e:
            logger.debug("Metrics handler error: %s", e)

    async def _process(self, event: AgentWallEvent) -> None:
        et = event.event_type
        aid = event.agent_id or "unknown"

        if et == EventType.AGENT_START:
            if _PROMETHEUS_AVAILABLE:
                ACTIVE_RUNS.inc()
            else:
                _in_memory.set_gauge("agentwall_active_runs", _in_memory.gauges.get("agentwall_active_runs", 0) + 1)

        elif et == EventType.AGENT_END:
            status = "error" if event.payload.get("error") else "success"
            if _PROMETHEUS_AVAILABLE:
                AGENT_RUNS_TOTAL.labels(agent_id=aid, status=status).inc()
                ACTIVE_RUNS.dec()
                if tokens := event.payload.get("total_tokens"):
                    TOKENS_USED.labels(agent_id=aid).inc(tokens)
                if cost := event.payload.get("total_cost_usd"):
                    COST_USD.labels(agent_id=aid).inc(cost)
            else:
                _in_memory.inc("agentwall_agent_runs_total", labels={"agent_id": aid, "status": status})

        elif et == EventType.THREAT_DETECTED:
            threat = event.payload.get("threat", "unknown")
            if _PROMETHEUS_AVAILABLE:
                THREATS_TOTAL.labels(threat_type=threat, severity=event.severity).inc()
            else:
                _in_memory.inc("agentwall_threats_total", labels={"threat_type": threat})

        elif et == EventType.TOOL_CALL:
            tool = event.payload.get("tool", "unknown")
            if _PROMETHEUS_AVAILABLE:
                TOOL_CALLS_TOTAL.labels(tool_name=tool, status="called").inc()
            else:
                _in_memory.inc("agentwall_tool_calls_total", labels={"tool_name": tool})

        elif et == EventType.TOOL_BLOCKED:
            tool = event.payload.get("tool", "unknown")
            if _PROMETHEUS_AVAILABLE:
                TOOL_CALLS_TOTAL.labels(tool_name=tool, status="blocked").inc()

        elif et == EventType.POLICY_VIOLATION:
            policy = event.payload.get("policy_name", "unknown")
            if _PROMETHEUS_AVAILABLE:
                POLICY_VIOLATIONS.labels(policy_name=policy).inc()
            else:
                _in_memory.inc("agentwall_policy_violations_total", labels={"policy_name": policy})
