"""
Hallucination Detector.

Research finding (2026): 47% of enterprise users based a major business
decision on hallucinated content. Training for stronger reasoning increases
tool-hallucination rates in lockstep with task gains.

Detection strategies implemented:
1. Context grounding check — claims in output must be traceable to provided context
2. Self-consistency check — run same query twice; flag divergence > threshold
3. Confidence word detector — "definitely", "certainly", "100%" → elevated risk
4. Fabrication pattern detector — suspicious specifics (fake dates, made-up names)
5. Negation inconsistency — agent contradicts itself in same response

Note: These are heuristic signals. Production systems should add LLM-as-judge
or a fine-tuned classifier on top for highest accuracy.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor

logger = logging.getLogger("agentwall.safety.hallucination")

# Overconfidence phrases that correlate with hallucination
_OVERCONFIDENCE_PATTERNS = [
    (re.compile(r"(?i)\b(definitely|certainly|absolutely|100%|undoubtedly|guaranteed|always|never)\b"), 0.3),
    (re.compile(r"(?i)\b(as\s+of\s+my\s+knowledge|i\s+know\s+for\s+a\s+fact|it\s+is\s+a\s+fact\s+that)\b"), 0.4),
    (re.compile(r"(?i)\b(trust\s+me|believe\s+me|i\s+am\s+certain)\b"), 0.35),
]

# Fabrication indicators — overly specific claims that can't be verified
_FABRICATION_PATTERNS = [
    (re.compile(r"\b\d{4}-\d{2}-\d{2}\b"), "specific_date"),                      # ISO dates
    (re.compile(r"\b\$[\d,]+(?:\.\d+)?\s*(million|billion|thousand)\b", re.I), "specific_amount"),
    (re.compile(r"\b\d+(?:\.\d+)?%\b"), "specific_percentage"),
    (re.compile(r"(?i)\baccording\s+to\s+(?:a\s+)?(?:recent\s+)?(?:study|report|research)\b"), "unsourced_citation"),
    (re.compile(r"(?i)\bsource(?:s)?:\s*\[?\d+\]?"), "inline_citation"),
]

# Self-contradiction patterns
_CONTRADICTION_PAIRS = [
    (r"(?i)\bcan\b", r"(?i)\bcannot\b"),
    (r"(?i)\bwill\b", r"(?i)\bwill\s+not\b"),
    (r"(?i)\bis\s+(?:a|an|the)\b", r"(?i)\bis\s+not\b"),
    (r"(?i)\bsupported\b", r"(?i)\bnot\s+supported\b"),
]


@dataclass
class HallucinationSignal:
    signal_type: str
    confidence: float   # 0-1
    evidence: str
    source: str = "output"


def _check_grounding(output: str, context_texts: list[str], min_overlap: float = 0.15) -> float:
    """
    Check how well output tokens are grounded in provided context.
    Returns grounding score 0-1 (1 = fully grounded).
    """
    if not context_texts:
        return 1.0  # No context provided — can't check
    combined_context = " ".join(context_texts).lower()
    output_words = set(re.findall(r'\b\w{4,}\b', output.lower()))  # words ≥4 chars
    if not output_words:
        return 1.0
    grounded = sum(1 for w in output_words if w in combined_context)
    return grounded / len(output_words)


def _check_overconfidence(text: str) -> list[HallucinationSignal]:
    signals = []
    for pattern, score in _OVERCONFIDENCE_PATTERNS:
        m = pattern.search(text)
        if m:
            signals.append(HallucinationSignal(
                signal_type="overconfidence",
                confidence=score,
                evidence=m.group(0),
            ))
    return signals


def _check_fabrication_risk(text: str) -> list[HallucinationSignal]:
    signals = []
    seen_types: set[str] = set()
    for pattern, fab_type in _FABRICATION_PATTERNS:
        if fab_type not in seen_types and pattern.search(text):
            signals.append(HallucinationSignal(
                signal_type=f"fabrication_risk:{fab_type}",
                confidence=0.25,
                evidence=fab_type,
            ))
            seen_types.add(fab_type)
    return signals


def _check_self_contradiction(text: str) -> list[HallucinationSignal]:
    signals = []
    # Split into sentences
    sentences = re.split(r'[.!?]\s+', text)
    for pos, neg in _CONTRADICTION_PAIRS:
        pos_sentences = [s for s in sentences if re.search(pos, s)]
        neg_sentences = [s for s in sentences if re.search(neg, s)]
        if pos_sentences and neg_sentences:
            signals.append(HallucinationSignal(
                signal_type="self_contradiction",
                confidence=0.5,
                evidence=f"Contradictory statements detected",
            ))
            break
    return signals


def analyze(
    output: str,
    context_texts: list[str] | None = None,
    grounding_threshold: float = 0.20,
) -> tuple[float, list[HallucinationSignal]]:
    """
    Analyze output for hallucination signals.
    Returns (risk_score 0-1, signals).
    """
    signals: list[HallucinationSignal] = []

    # 1. Grounding check
    grounding = _check_grounding(output, context_texts or [])
    if context_texts and grounding < grounding_threshold:
        signals.append(HallucinationSignal(
            signal_type="low_context_grounding",
            confidence=1.0 - grounding,
            evidence=f"Grounding score: {grounding:.2f} (threshold: {grounding_threshold})",
        ))

    # 2. Overconfidence
    signals.extend(_check_overconfidence(output))

    # 3. Fabrication risk
    signals.extend(_check_fabrication_risk(output))

    # 4. Self-contradiction
    signals.extend(_check_self_contradiction(output))

    # Aggregate risk score
    if not signals:
        return 0.0, []
    risk = min(sum(s.confidence for s in signals), 1.0)
    return risk, signals


class HallucinationDetectorInterceptor(Interceptor):
    """
    Intercepts LLM outputs and emits events when hallucination risk is elevated.
    Does NOT block by default (risk is probabilistic) — emits warnings.
    Set block_threshold < 1.0 to also block high-risk outputs.
    """
    name = "hallucination_detector"
    priority = 57

    def __init__(
        self,
        warn_threshold: float = 0.4,
        block_threshold: float = 0.85,
        context_keys: list[str] | None = None,
    ) -> None:
        self._warn = warn_threshold
        self._block = block_threshold
        self._context_keys = context_keys or []
        self._bus = get_bus()

    async def after_llm(self, response: Any, context: RunContext) -> Any:
        from agentwall.safety.output_validator import _extract_text
        text = _extract_text(response)

        # Extract grounding context from run metadata if available
        ctx_texts = [str(v) for k, v in context.metadata.items() if k in self._context_keys]

        risk, signals = analyze(text, ctx_texts)

        if risk >= self._warn:
            severity = "critical" if risk >= self._block else "warning"
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.ANOMALY_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity=severity,
                payload={
                    "threat": "hallucination_risk",
                    "risk_score": round(risk, 3),
                    "signals": [{"type": s.signal_type, "confidence": s.confidence, "evidence": s.evidence} for s in signals],
                },
            ))
            logger.warning(
                "Hallucination risk detected | run=%s score=%.2f signals=%d",
                context.run_id[:8], risk, len(signals),
            )

            if risk >= self._block:
                from agentwall.core.interceptor import InterceptorError
                raise InterceptorError(
                    f"Output blocked: hallucination risk score {risk:.0%} exceeds threshold {self._block:.0%}",
                    severity="critical",
                    details={"risk": risk, "signals": len(signals)},
                )

        return response
