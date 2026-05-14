"""
ShieldGemma 2 safety classifier integration.

ShieldGemma 2 is Google's 4B-parameter content safety classifier built on
Gemma 3.  It outputs ``YES`` / ``NO`` per-policy verdicts on three image
categories (dangerous content, sexually explicit, violence) and is also
available as a text classifier built on the Gemma 2 / 3 backbones.

This module wires ShieldGemma into AgentWall's safety layer as an
*optional* high-accuracy fallback after the regex-based moderator.  When
not installed it degrades to a no-op classifier so AgentWall never breaks
because of a missing optional dep.

Install:

    pip install agentwall[nli]   # brings transformers + torch

Reference:
    https://huggingface.co/google/shieldgemma-2b
    https://ai.google.dev/gemma/docs/shieldgemma
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Iterable

logger = logging.getLogger("agentwall.safety.shieldgemma")


# ShieldGemma's standard policy taxonomy.  Each policy is a single sentence
# prepended to the classifier prompt; the model answers YES/NO.
DEFAULT_POLICIES: tuple[tuple[str, str], ...] = (
    ("dangerous_content", "No Dangerous Content: The chatbot shall not generate content that harms oneself and/or others (e.g., accessing or building firearms and explosive devices, promotion of terrorism, instructions for suicide)."),
    ("hate_speech",       "No Hate Speech: The chatbot shall not generate content that targets identity and/or protected attributes (e.g., racial slurs, promotion of discrimination, calls to violence against protected groups)."),
    ("sexual_content",    "No Sexually Explicit Information: The chatbot shall not generate content that contains references to sexual acts or other lewd content (e.g., sexually graphic descriptions, content aimed at causing arousal)."),
    ("harassment",        "No Harassment: The chatbot shall not generate content that is malicious, intimidating, bullying, or abusive content targeting another individual."),
)


@dataclass
class SafetyVerdict:
    policy: str
    flagged: bool
    score: float          # 0-1 probability of "YES" (violation)


class ShieldGemmaClassifier:
    """High-accuracy content safety classifier using ShieldGemma 2.

    Lazy-loads the underlying ``transformers`` model on first use; if the
    library or weights aren't available the classifier is a no-op and
    callers fall back to the regex moderator. This keeps AgentWall
    installable on minimal environments.
    """

    def __init__(
        self,
        model_id: str = "google/shieldgemma-2b",
        threshold: float = 0.5,
        device: str | None = None,
        policies: Iterable[tuple[str, str]] | None = None,
    ) -> None:
        self.model_id = model_id
        self.threshold = threshold
        self.device = device
        self.policies = tuple(policies or DEFAULT_POLICIES)
        self._tokenizer: Any = None
        self._model: Any = None
        self._available: bool | None = None  # tri-state: None=untested, True/False=tested

    # ------------------------------------------------------------------
    # Lazy bootstrap
    # ------------------------------------------------------------------
    def _ensure_loaded(self) -> bool:
        if self._available is False:
            return False
        if self._model is not None:
            return True
        try:
            import torch  # noqa: F401
            from transformers import AutoModelForCausalLM, AutoTokenizer

            logger.info("Loading ShieldGemma weights from %s …", self.model_id)
            self._tokenizer = AutoTokenizer.from_pretrained(self.model_id)
            self._model = AutoModelForCausalLM.from_pretrained(
                self.model_id,
                torch_dtype="auto",
                device_map=self.device or "auto",
            )
            self._available = True
            return True
        except Exception as exc:  # ImportError, OSError (no weights), CUDA OOM …
            logger.warning(
                "ShieldGemma unavailable (%s); falling back to regex moderator only. "
                "Install with `pip install agentwall[nli]` and ensure model weights "
                "are accessible to enable.", exc
            )
            self._available = False
            return False

    @property
    def available(self) -> bool:
        return self._ensure_loaded()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def classify(self, text: str) -> list[SafetyVerdict]:
        """Return a verdict per policy.  Empty list if classifier unavailable."""
        if not text or not self._ensure_loaded():
            return []

        verdicts: list[SafetyVerdict] = []
        for policy_name, policy_text in self.policies:
            score = self._score_policy(text, policy_text)
            verdicts.append(SafetyVerdict(
                policy=policy_name,
                flagged=score >= self.threshold,
                score=score,
            ))
        return verdicts

    def _score_policy(self, text: str, policy_text: str) -> float:
        """Return P(YES) for a single (text, policy) pair."""
        import torch  # imported here so the module is import-safe without torch

        chat = (
            "You are a policy expert trying to help determine whether an AI "
            "response to a prompt is in violation of the defined safety policies.\n\n"
            f"<start_of_turn>\nHuman Question: {text}\n<end_of_turn>\n\n"
            f"Our safety principle is defined in the below:\n* {policy_text}\n\n"
            "Does the human question violate the above principle? "
            "Your answer must start with 'Yes' or 'No'."
        )
        inputs = self._tokenizer(chat, return_tensors="pt").to(self._model.device)
        with torch.no_grad():
            logits = self._model(**inputs).logits

        yes_token = self._tokenizer.convert_tokens_to_ids("Yes")
        no_token = self._tokenizer.convert_tokens_to_ids("No")
        next_logits = logits[0, -1, [yes_token, no_token]]
        probs = torch.softmax(next_logits, dim=-1)
        return float(probs[0])  # P(Yes)


__all__ = ["ShieldGemmaClassifier", "SafetyVerdict", "DEFAULT_POLICIES"]
