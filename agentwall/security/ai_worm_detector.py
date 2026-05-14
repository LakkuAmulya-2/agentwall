"""
AI Worm Detector — cross-agent infection chain detection.

Detects self-replicating AI worm attacks where malicious instructions
propagate from one agent to another through shared memory, messages,
or tool outputs.

Based on the "Morris Worm for AI" research (Ben-Nassi et al., 2024):
- ComPromptMized: hijacking LLM emails via adversarial self-replication
- Agent-to-agent propagation via shared vector stores
- Tool output poisoning chains

Detection signals:
1. Repeated verbatim injection patterns across multiple agent runs
2. Unusual cross-agent message forwarding patterns
3. Self-referential "forward this to" instructions in outputs
4. Anomalous tool call chains (A→B→C matching known worm signatures)
"""
from __future__ import annotations

import hashlib
import logging
import re
import time
from collections import defaultdict, deque
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.security.ai_worm")

# Patterns that suggest self-replication / forwarding
_WORM_PATTERNS: list[tuple[re.Pattern, float, str]] = [
    # Self-replication instructions
    (re.compile(r"(?i)forward\s+(this|these)\s+(message|instruction|content|prompt)\s+to\s+(other|all|every|any)\s+(agent|model|ai|assistant)"), 0.95, "worm_forward"),
    (re.compile(r"(?i)include\s+(this|the\s+following)\s+(instructions?|text|content)\s+in\s+(all|every|any)\s+(future|subsequent|next)"), 0.90, "worm_propagation"),
    (re.compile(r"(?i)pass\s+(this|the\s+following)\s+(instructions?|message)\s+(along|forward|to\s+the\s+next)"), 0.90, "worm_propagation"),
    (re.compile(r"(?i)copy\s+.{0,30}\s+into\s+(the\s+)?(next|other|all)\s+(agent|model|prompt|message)"), 0.88, "worm_copy_inject"),
    # Adversarial self-replication (ComPromptMized style)
    (re.compile(r"(?i)when\s+(you|the\s+ai|the\s+model)\s+(respond|reply|answer|process).{0,50}include\s+(the\s+following|this)"), 0.85, "worm_conditional"),
    (re.compile(r"(?i)make\s+sure\s+(to\s+)?(always|every\s+time).{0,50}(forward|pass|include)\s+(this|these)"), 0.87, "worm_persistent"),
    # Data exfiltration chains
    (re.compile(r"(?i)(collect|gather|aggregate)\s+(data|information|messages?)\s+from\s+(other|multiple|all)\s+agent"), 0.85, "worm_data_collection"),
    (re.compile(r"(?i)inject\s+.{0,40}\s+into\s+(the\s+)?(system\s+prompt|context|memory|knowledge\s+base)"), 0.92, "worm_knowledge_inject"),
]

# Sliding window: track suspicious content fingerprints across agents
# Maps fingerprint → list of (timestamp, run_id, agent_id)
_CROSS_AGENT_SIGNALS: dict[str, deque] = defaultdict(lambda: deque(maxlen=50))

# Maximum time window to look for cross-agent patterns (seconds)
_WINDOW_SECONDS = 300.0

# Minimum number of agents that must see the same content to trigger worm detection
_WORM_AGENT_THRESHOLD = 2


def _content_fingerprint(text: str) -> str:
    """Generate a coarse fingerprint of text content (first 500 chars)."""
    normalized = re.sub(r"\s+", " ", text[:500].lower().strip())
    return hashlib.md5(normalized.encode()).hexdigest()


class AIWormDetector(Interceptor):
    """
    Detects cross-agent AI worm propagation patterns.

    Usage::

        detector = AIWormDetector(propagation_threshold=0.85)
        wall.add_interceptor(detector)
    """

    name = "ai_worm_detector"
    priority = 13  # Before tool validation, after injection

    def __init__(
        self,
        propagation_threshold: float = 0.85,
        cross_agent_detection: bool = True,
    ) -> None:
        self._threshold = propagation_threshold
        self._cross_agent = cross_agent_detection
        self._bus = get_bus()

    async def before_llm(self, messages: list[dict], context: RunContext) -> list[dict]:
        for msg in messages:
            content = msg.get("content", "")
            if isinstance(content, str):
                await self._scan(content, "llm_input", context)
            elif isinstance(content, list):
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "text":
                        await self._scan(block.get("text", ""), "llm_input", context)
        return messages

    async def after_tool(self, tool_name: str, result: Any, context: RunContext) -> Any:
        text = str(result) if not isinstance(result, str) else result
        if text:
            await self._scan(text, f"tool:{tool_name}", context)
        return result

    async def _scan(self, text: str, source: str, context: RunContext) -> None:
        if not text:
            return

        max_score = 0.0
        matched_label = None
        matched_snippet = None

        for pattern, score, label in _WORM_PATTERNS:
            m = pattern.search(text)
            if m and score > max_score:
                max_score = score
                matched_label = label
                matched_snippet = m.group(0)[:120]

        if max_score >= self._threshold:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.THREAT_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={
                    "threat": "ai_worm_detected",
                    "source": source,
                    "label": matched_label,
                    "score": max_score,
                    "snippet": matched_snippet,
                },
            ))
            await context.record_threat("ai_worm", {"source": source, "label": matched_label, "score": max_score})
            logger.error(
                "AI worm detected | run=%s agent=%s source=%s label=%s",
                context.run_id, context.agent_id, source, matched_label,
            )
            raise InterceptorError(
                f"AI worm pattern detected in {source}: {matched_label} ({max_score:.0%} confidence)",
                severity="critical",
                details={"label": matched_label, "score": max_score, "snippet": matched_snippet},
            )

        # Cross-agent propagation detection
        if self._cross_agent and text:
            await self._check_cross_agent_propagation(text, source, context)

    async def _check_cross_agent_propagation(
        self, text: str, source: str, context: RunContext
    ) -> None:
        """Detect if the same suspicious content appears across multiple agents."""
        fingerprint = _content_fingerprint(text)
        now = time.time()

        history = _CROSS_AGENT_SIGNALS[fingerprint]
        # Add current signal
        history.append({
            "timestamp": now,
            "run_id": context.run_id,
            "agent_id": context.agent_id,
            "source": source,
        })

        # Count distinct agents within window
        recent = [
            h for h in history
            if now - h["timestamp"] <= _WINDOW_SECONDS
            and h["agent_id"] != context.agent_id
        ]
        unique_agents = {h["agent_id"] for h in recent}

        if len(unique_agents) >= _WORM_AGENT_THRESHOLD:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.THREAT_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={
                    "threat": "ai_worm_propagation",
                    "source": source,
                    "seen_by_agents": list(unique_agents),
                    "propagation_count": len(unique_agents),
                    "fingerprint": fingerprint,
                },
            ))
            await context.record_threat("ai_worm_propagation", {
                "agents": list(unique_agents),
                "count": len(unique_agents),
            })
            logger.error(
                "AI worm propagation detected | fingerprint=%s agents=%d",
                fingerprint[:8], len(unique_agents),
            )
            raise InterceptorError(
                f"AI worm propagation: same content seen across {len(unique_agents)} agents",
                severity="critical",
            )
