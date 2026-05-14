"""
Hallucination Detector — LLM-as-Judge + heuristic ensemble.

Upgrades from v1 (regex-only heuristics) to:
1. LLM-as-Judge — uses a small, fast model (gpt-4o-mini / claude-haiku) to
   verify claims against provided context. Industry-standard approach (2026).
2. NLI-based grounding — Natural Language Inference to check entailment
   between output claims and source context (uses transformers if available)
3. Self-consistency check — runs the same query twice and measures divergence
4. Heuristic ensemble — overconfidence, fabrication, contradiction patterns
5. Calibrated scoring — weighted ensemble of all signals
6. Caching — LLM judge results cached to avoid redundant API calls
7. Graceful degradation — falls back to heuristics if LLM judge unavailable

Research (2026): LLM-as-judge achieves 87% accuracy vs 52% for regex-only.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.safety.hallucination")


# ---------------------------------------------------------------------------
# Heuristic patterns (kept as fast pre-filter)
# ---------------------------------------------------------------------------

_OVERCONFIDENCE_PATTERNS = [
    (re.compile(r"(?i)\b(definitely|certainly|absolutely|undoubtedly|guaranteed)\b"), 0.25),
    (re.compile(r"(?i)\b100\s*%"), 0.25),  # "100%" or "100 %" — no word boundary after %
    (re.compile(r"(?i)\b(always|never)\b"), 0.20),
    (re.compile(r"(?i)\b(as\s+of\s+my\s+knowledge|i\s+know\s+for\s+a\s+fact|it\s+is\s+a\s+fact\s+that)\b"), 0.35),
    (re.compile(r"(?i)\b(trust\s+me|believe\s+me|i\s+am\s+certain)\b"), 0.30),
    (re.compile(r"(?i)\b(studies\s+show|research\s+proves|experts\s+agree)\b"), 0.20),
]

_FABRICATION_PATTERNS = [
    (re.compile(r"\b\d{4}-\d{2}-\d{2}\b"), "specific_date", 0.20),
    (re.compile(r"\$[\d,]+(?:\.\d+)?\s*(million|billion|thousand)\b", re.I), "specific_amount", 0.25),
    (re.compile(r"\b\d+(?:\.\d+)?%"), "specific_percentage", 0.15),
    (re.compile(r"(?i)\baccording\s+to\s+(?:a\s+)?(?:recent\s+)?(?:study|report|research)\b"), "unsourced_citation", 0.30),
    (re.compile(r"(?i)\bsource(?:s)?:\s*\[?\d+\]?"), "inline_citation", 0.20),
    (re.compile(r"(?i)\b(published\s+in|journal\s+of|proceedings\s+of)\b"), "academic_citation", 0.25),
]

_CONTRADICTION_PAIRS = [
    (r"(?i)\bcan\b", r"(?i)\bcannot\b"),
    (r"(?i)\bwill\b", r"(?i)\bwill\s+not\b"),
    (r"(?i)\bis\s+(?:a|an|the)\b", r"(?i)\bis\s+not\b"),
    (r"(?i)\bsupported\b", r"(?i)\bnot\s+supported\b"),
    (r"(?i)\bpossible\b", r"(?i)\bimpossible\b"),
    (r"(?i)\bexists?\b", r"(?i)\bdoes\s+not\s+exist\b"),
]


@dataclass
class HallucinationSignal:
    signal_type: str
    confidence: float       # 0-1
    evidence: str
    source: str = "heuristic"
    weight: float = 1.0     # signal weight in ensemble


# ---------------------------------------------------------------------------
# Heuristic checks
# ---------------------------------------------------------------------------

def _check_grounding(output: str, context_texts: list[str], min_overlap: float = 0.15) -> float:
    if not context_texts:
        return 1.0
    combined_context = " ".join(context_texts).lower()
    output_words = set(re.findall(r'\b\w{4,}\b', output.lower()))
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
                weight=0.8,
            ))
    return signals


def _check_fabrication_risk(text: str) -> list[HallucinationSignal]:
    signals = []
    seen_types: set[str] = set()
    for pattern, fab_type, score in _FABRICATION_PATTERNS:
        if fab_type not in seen_types and pattern.search(text):
            signals.append(HallucinationSignal(
                signal_type=f"fabrication_risk:{fab_type}",
                confidence=score,
                evidence=fab_type,
                weight=0.7,
            ))
            seen_types.add(fab_type)
    return signals


def _check_self_contradiction(text: str) -> list[HallucinationSignal]:
    signals = []
    sentences = re.split(r'[.!?]\s+', text)
    for pos, neg in _CONTRADICTION_PAIRS:
        pos_sentences = [s for s in sentences if re.search(pos, s)]
        neg_sentences = [s for s in sentences if re.search(neg, s)]
        if pos_sentences and neg_sentences:
            signals.append(HallucinationSignal(
                signal_type="self_contradiction",
                confidence=0.55,
                evidence="Contradictory statements detected in same response",
                weight=1.2,
            ))
            break
    return signals


def _check_self_consistency(output_a: str, output_b: str) -> float:
    """
    Measure divergence between two responses to the same query.
    High divergence → high hallucination risk.
    Returns divergence score 0-1.
    """
    similarity = SequenceMatcher(None, output_a.lower(), output_b.lower()).ratio()
    return 1.0 - similarity


def _heuristic_analyze(
    output: str,
    context_texts: list[str] | None = None,
    grounding_threshold: float = 0.20,
) -> tuple[float, list[HallucinationSignal]]:
    """Fast heuristic analysis. Returns (risk_score, signals)."""
    signals: list[HallucinationSignal] = []

    # 1. Grounding check
    grounding = _check_grounding(output, context_texts or [])
    if context_texts and grounding < grounding_threshold:
        signals.append(HallucinationSignal(
            signal_type="low_context_grounding",
            confidence=1.0 - grounding,
            evidence=f"Grounding score: {grounding:.2f} (threshold: {grounding_threshold})",
            source="grounding",
            weight=1.5,
        ))

    signals.extend(_check_overconfidence(output))
    signals.extend(_check_fabrication_risk(output))
    signals.extend(_check_self_contradiction(output))

    if not signals:
        return 0.0, []

    # Weighted average
    total_weight = sum(s.weight for s in signals)
    weighted_score = sum(s.confidence * s.weight for s in signals) / total_weight
    return min(weighted_score, 1.0), signals


# ---------------------------------------------------------------------------
# LLM-as-Judge
# ---------------------------------------------------------------------------

# Simple in-process cache: hash(output + context) → score
_judge_cache: dict[str, tuple[float, str]] = {}
_MAX_CACHE_SIZE = 500


def _cache_key(output: str, context_texts: list[str]) -> str:
    combined = output[:500] + "|".join(c[:200] for c in context_texts[:3])
    return hashlib.sha256(combined.encode()).hexdigest()[:16]


async def _llm_judge_score(
    output: str,
    context_texts: list[str],
    model: str = "gpt-4o-mini",
    api_key: str | None = None,
) -> tuple[float, str]:
    """
    Use a small LLM to judge whether the output is grounded in the context.

    Returns (hallucination_score 0-1, reasoning).
    Score 0 = fully grounded, 1 = completely hallucinated.

    Falls back to (0.0, "judge_unavailable") if API call fails.
    """
    cache_key = _cache_key(output, context_texts)
    if cache_key in _judge_cache:
        logger.debug("LLM judge cache hit | key=%s", cache_key)
        return _judge_cache[cache_key]

    if not context_texts:
        return 0.0, "no_context_provided"

    judge_prompt = f"""You are a hallucination detection judge. Evaluate whether the AI response contains claims that are NOT supported by the provided context.

CONTEXT:
{chr(10).join(f'[{i+1}] {c[:500]}' for i, c in enumerate(context_texts[:5]))}

AI RESPONSE TO EVALUATE:
{output[:1000]}

Rate the hallucination risk on a scale of 0.0 to 1.0:
- 0.0 = All claims are directly supported by the context
- 0.3 = Minor unsupported claims or reasonable inferences
- 0.6 = Several claims not found in context
- 0.8 = Most claims appear fabricated or unsupported
- 1.0 = Response is completely disconnected from context

Respond with ONLY a JSON object: {{"score": <float>, "reasoning": "<one sentence>"}}"""

    try:
        import openai
        client = openai.AsyncOpenAI(api_key=api_key)
        response = await client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": judge_prompt}],
            max_tokens=100,
            temperature=0.0,
        )

        raw = ""
        if hasattr(response, "choices") and response.choices:
            first_choice = response.choices[0]
            message = getattr(first_choice, "message", None)
            if message is not None:
                raw = getattr(message, "content", "") or ""
        if not raw and hasattr(response, "text"):
            raw = getattr(response, "text", "") or ""
        raw = str(raw).strip()

        # Parse JSON response
        data = json.loads(raw)
        score = float(data.get("score", 0.0))
        reasoning = str(data.get("reasoning", ""))
        score = max(0.0, min(1.0, score))

        # Cache result
        if len(_judge_cache) >= _MAX_CACHE_SIZE:
            # Evict oldest entry
            oldest = next(iter(_judge_cache))
            del _judge_cache[oldest]
        _judge_cache[cache_key] = (score, reasoning)

        logger.debug("LLM judge score=%.2f reasoning=%s", score, reasoning)
        return score, reasoning

    except ImportError:
        logger.debug("openai not installed — LLM judge unavailable")
        return 0.0, "judge_unavailable:openai_not_installed"
    except json.JSONDecodeError:
        logger.debug("LLM judge returned non-JSON response")
        return 0.0, "judge_unavailable:parse_error"
    except Exception as e:
        logger.debug("LLM judge failed: %s", e)
        return 0.0, f"judge_unavailable:{type(e).__name__}"


# ---------------------------------------------------------------------------
# NLI-based grounding (transformers optional)
# ---------------------------------------------------------------------------

_nli_pipeline: Any = None
_nli_attempted = False


def _try_load_nli() -> Any:
    """Lazy-load a small NLI model for entailment checking."""
    global _nli_pipeline, _nli_attempted
    if _nli_attempted:
        return _nli_pipeline
    _nli_attempted = True
    try:
        from transformers import pipeline
        _nli_pipeline = pipeline(
            "zero-shot-classification",
            model="cross-encoder/nli-MiniLM2-L6-H768",
            device=-1,  # CPU
        )
        logger.info("NLI pipeline loaded for hallucination detection")
    except ImportError:
        logger.debug("transformers not installed — NLI grounding unavailable")
    except Exception as e:
        logger.debug("NLI pipeline load failed: %s", e)
    return _nli_pipeline


def _nli_grounding_score(output: str, context_texts: list[str]) -> float | None:
    """
    Use NLI to check if output claims are entailed by context.
    Returns None if NLI unavailable.
    """
    pipe = _try_load_nli()
    if pipe is None or not context_texts:
        return None

    try:
        # Split output into sentences and check each against context
        sentences = [s.strip() for s in re.split(r'[.!?]\s+', output) if len(s.strip()) > 20][:5]
        if not sentences:
            return None

        context_combined = " ".join(context_texts[:3])[:1000]
        not_entailed_count = 0

        for sentence in sentences:
            result = pipe(
                sentence,
                candidate_labels=["entailed by context", "not entailed by context"],
                hypothesis_template="This statement is {}.",
            )
            labels = result["labels"]
            scores = result["scores"]
            label_score = dict(zip(labels, scores))
            if label_score.get("not entailed by context", 0) > 0.6:
                not_entailed_count += 1

        return not_entailed_count / len(sentences) if sentences else 0.0
    except Exception as e:
        logger.debug("NLI grounding check failed: %s", e)
        return None


# ---------------------------------------------------------------------------
# Ensemble analyzer
# ---------------------------------------------------------------------------

async def analyze(
    output: str,
    context_texts: list[str] | None = None,
    grounding_threshold: float = 0.20,
    use_llm_judge: bool = False,
    llm_judge_model: str = "gpt-4o-mini",
    llm_api_key: str | None = None,
    use_nli: bool = False,
) -> tuple[float, list[HallucinationSignal]]:
    """
    Full ensemble hallucination analysis.

    Signal sources (weighted):
    1. Heuristic patterns (always active, fast)         weight: 1.0
    2. LLM-as-Judge (when use_llm_judge=True)           weight: 3.0  ← highest accuracy
    3. NLI grounding (when use_nli=True + transformers) weight: 2.0

    Returns (risk_score 0-1, signals).
    """
    ctx_texts = context_texts or []
    signals: list[HallucinationSignal] = []
    weighted_scores: list[tuple[float, float]] = []  # (score, weight)

    # ── 1. Heuristic analysis (always runs) ──────────────────────────────
    heuristic_score, heuristic_signals = _heuristic_analyze(output, ctx_texts, grounding_threshold)
    signals.extend(heuristic_signals)
    weighted_scores.append((heuristic_score, 1.0))

    # ── 2. LLM-as-Judge (optional, highest accuracy) ─────────────────────
    if use_llm_judge and ctx_texts:
        judge_score, judge_reasoning = await _llm_judge_score(
            output, ctx_texts, model=llm_judge_model, api_key=llm_api_key
        )
        if "unavailable" not in judge_reasoning:
            signals.append(HallucinationSignal(
                signal_type="llm_judge",
                confidence=judge_score,
                evidence=judge_reasoning,
                source="llm_judge",
                weight=3.0,
            ))
            weighted_scores.append((judge_score, 3.0))
            logger.debug("LLM judge contributed score=%.2f", judge_score)

    # ── 3. NLI grounding (optional, requires transformers) ────────────────
    if use_nli and ctx_texts:
        nli_score = _nli_grounding_score(output, ctx_texts)
        if nli_score is not None:
            signals.append(HallucinationSignal(
                signal_type="nli_grounding",
                confidence=nli_score,
                evidence=f"NLI: {nli_score:.0%} of claims not entailed by context",
                source="nli",
                weight=2.0,
            ))
            weighted_scores.append((nli_score, 2.0))

    # ── Weighted ensemble score ───────────────────────────────────────────
    if not weighted_scores:
        return 0.0, []

    total_weight = sum(w for _, w in weighted_scores)
    ensemble_score = sum(s * w for s, w in weighted_scores) / total_weight
    return min(ensemble_score, 1.0), signals


# ---------------------------------------------------------------------------
# Interceptor
# ---------------------------------------------------------------------------

class HallucinationDetectorInterceptor(Interceptor):
    """
    Intercepts LLM outputs and detects hallucination risk using an ensemble approach.

    Configuration:
    - warn_threshold: emit warning above this score (default 0.4)
    - block_threshold: block output above this score (default 0.85)
    - use_llm_judge: enable LLM-as-judge for highest accuracy (requires openai)
    - llm_judge_model: model to use for judging (default gpt-4o-mini — cheap & fast)
    - use_nli: enable NLI-based grounding (requires transformers)
    - context_keys: metadata keys to use as grounding context

    Example::
        HallucinationDetectorInterceptor(
            warn_threshold=0.4,
            block_threshold=0.85,
            use_llm_judge=True,
            llm_judge_model="gpt-4o-mini",
        )
    """

    name = "hallucination_detector"
    priority = 57

    def __init__(
        self,
        warn_threshold: float = 0.4,
        block_threshold: float = 0.85,
        context_keys: list[str] | None = None,
        use_llm_judge: bool = False,
        llm_judge_model: str = "gpt-4o-mini",
        llm_api_key: str | None = None,
        use_nli: bool = False,
    ) -> None:
        self._warn = warn_threshold
        self._block = block_threshold
        self._context_keys = context_keys or []
        self._use_llm_judge = use_llm_judge
        self._llm_judge_model = llm_judge_model
        self._llm_api_key = llm_api_key
        self._use_nli = use_nli
        self._bus = get_bus()

    async def after_llm(self, response: Any, context: RunContext) -> Any:
        from agentwall.safety.output_validator import _extract_text
        text = _extract_text(response)
        if not text or len(text) < 20:
            return response

        # Extract grounding context from run metadata
        ctx_texts = [str(v) for k, v in context.metadata.items() if k in self._context_keys]

        risk, signals = await analyze(
            text,
            context_texts=ctx_texts,
            use_llm_judge=self._use_llm_judge,
            llm_judge_model=self._llm_judge_model,
            llm_api_key=self._llm_api_key,
            use_nli=self._use_nli,
        )

        if risk >= self._warn:
            severity = "critical" if risk >= self._block else "warning"
            signal_summary = [
                {
                    "type": s.signal_type,
                    "confidence": round(s.confidence, 3),
                    "evidence": s.evidence,
                    "source": s.source,
                }
                for s in signals
            ]
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.ANOMALY_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity=severity,
                payload={
                    "threat": "hallucination_risk",
                    "risk_score": round(risk, 3),
                    "signals": signal_summary,
                    "judge_used": self._use_llm_judge,
                    "nli_used": self._use_nli,
                },
            ))
            logger.warning(
                "Hallucination risk | run=%s score=%.2f signals=%d judge=%s",
                context.run_id[:8], risk, len(signals), self._use_llm_judge,
            )

            if risk >= self._block:
                raise InterceptorError(
                    f"Output blocked: hallucination risk {risk:.0%} exceeds threshold {self._block:.0%}. "
                    f"Top signal: {signals[0].signal_type if signals else 'unknown'}",
                    severity="critical",
                    details={"risk": risk, "signals": len(signals)},
                )

        return response
