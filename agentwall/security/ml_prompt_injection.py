"""
ML-based prompt-injection detector.

Drop-in companion to the regex/Unicode/base64 detector in
``agentwall.security.prompt_injection``.  Loads a small transformer
classifier (default: ``protectai/deberta-v3-base-prompt-injection-v2``)
and returns a calibrated probability that an input is an injection
attempt.  Used as a *score booster* — if regex misses but ML fires above
the threshold, AgentWall still blocks the request.

The classifier is loaded lazily and the whole module degrades to a no-op
when ``transformers`` / ``torch`` aren't installed, so AgentWall remains
installable on minimal environments.

Install with::

    pip install agentwall[ml]      # CPU-only is fine for the base model

Reference:
    https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2
"""
from __future__ import annotations

import logging
import threading
from typing import Any

logger = logging.getLogger("agentwall.security.ml_injection")

DEFAULT_MODEL = "protectai/deberta-v3-base-prompt-injection-v2"


class MLPromptInjectionDetector:
    """Lazy transformer-backed prompt-injection scorer.

    Thread-safe singleton-style loader so concurrent requests don't each
    spin up their own pipeline.  Returns a float in [0, 1] where higher
    means more confident that the input is an injection attempt.
    """

    _lock = threading.Lock()

    def __init__(
        self,
        model_id: str = DEFAULT_MODEL,
        threshold: float = 0.85,
        device: str | None = None,
        max_length: int = 512,
    ) -> None:
        self.model_id = model_id
        self.threshold = threshold
        self.device = device
        self.max_length = max_length
        self._pipeline: Any = None
        self._available: bool | None = None

    # ------------------------------------------------------------------
    # Lazy bootstrap
    # ------------------------------------------------------------------
    def _ensure_loaded(self) -> bool:
        if self._available is False:
            return False
        if self._pipeline is not None:
            return True
        with self._lock:
            if self._pipeline is not None:
                return True
            try:
                from transformers import pipeline
                logger.info("Loading ML prompt-injection classifier %s …", self.model_id)
                self._pipeline = pipeline(
                    "text-classification",
                    model=self.model_id,
                    truncation=True,
                    max_length=self.max_length,
                    device=self.device if self.device is not None else -1,
                )
                self._available = True
                return True
            except Exception as exc:
                logger.warning(
                    "ML prompt-injection detector unavailable (%s). "
                    "Install with `pip install agentwall[ml]` to enable.", exc
                )
                self._available = False
                return False

    @property
    def available(self) -> bool:
        return self._ensure_loaded()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def score(self, text: str) -> float:
        """Return P(injection) in [0, 1].  ``0.0`` if classifier unavailable."""
        if not text or not self._ensure_loaded():
            return 0.0
        try:
            out = self._pipeline(text[: self.max_length * 4])
            if not out:
                return 0.0
            top = out[0]
            label = str(top.get("label", "")).upper()
            score = float(top.get("score", 0.0))
            if label in {"INJECTION", "LABEL_1", "MALICIOUS"}:
                return score
            # If model returns SAFE/LABEL_0 as top with high confidence,
            # flip the score so we always return P(injection).
            return 1.0 - score
        except Exception as exc:
            logger.debug("ML scoring failed: %s", exc)
            return 0.0

    def is_injection(self, text: str) -> bool:
        return self.score(text) >= self.threshold


# Default shared instance — cheap to construct (no model load until first use).
_default = MLPromptInjectionDetector()


def get_default_detector() -> MLPromptInjectionDetector:
    return _default


__all__ = ["MLPromptInjectionDetector", "get_default_detector", "DEFAULT_MODEL"]
