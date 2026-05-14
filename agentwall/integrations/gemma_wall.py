"""
Google Gemma integration for AgentWall.

Gemma is Google's family of open-weight models (Gemma 3 sizes: 270M / 1B /
4B / 12B / 27B, multimodal, 128K context, 140+ languages).  Future Gemma
releases (e.g. Gemma 4) plug in unchanged.

Two deployment shapes are supported:

1. **Hosted (Google AI Studio / Vertex AI)** via the ``google-genai`` SDK
   — wrap a ``genai.Client`` exactly like the other AgentWall integrations.
2. **Local (Hugging Face transformers)** via the optional ``transformers``
   + ``torch`` extras — wrap a ``transformers.pipeline("text-generation")``.

Why this matters: AgentWall now becomes a model-portable security layer.
You can swap GPT-4o → Gemma 3-27B → Llama 3 without changing your agent
code — the same guardrails, audit trail and trust score follow the run.

Install one of:

    pip install agentwall[google-genai]      # hosted Gemini / Gemma
    pip install agentwall[nli]                # local transformers (CPU/GPU)
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from agentwall.core.context import RunContext, get_current_context
from agentwall.core.interceptor import InterceptorError

logger = logging.getLogger("agentwall.integrations.gemma")

# Known Gemma model identifiers (kept here so the rest of AgentWall — budget
# guard, telemetry — can recognise Gemma traffic without string-sniffing.)
GEMMA_MODELS = (
    "gemma-3-270m",
    "gemma-3-1b",
    "gemma-3-4b",
    "gemma-3-12b",
    "gemma-3-27b",
    "gemma-3n-e2b",
    "gemma-3n-e4b",
)


def is_gemma_model(model_id: str | None) -> bool:
    if not model_id:
        return False
    needle = model_id.lower()
    return any(m in needle for m in GEMMA_MODELS)


class GemmaWall:
    """AgentWall protection for Gemma-family models.

    Usage (hosted Google AI Studio)::

        from google import genai
        from agentwall import AgentWall
        from agentwall.integrations.gemma_wall import GemmaWall

        wall = AgentWall()
        await wall.start()

        client = genai.Client(api_key="...")
        protected = GemmaWall(wall).wrap_client(client)

        # identical surface to the underlying SDK
        resp = await protected.aio.models.generate_content(
            model="gemma-3-27b-it",
            contents="Summarise the OWASP LLM Top 10",
        )

    Usage (local transformers)::

        from transformers import pipeline
        pipe = pipeline("text-generation", model="google/gemma-3-4b-it")
        protected = GemmaWall(wall).wrap_pipeline(pipe)
        out = await protected("Hello!")
    """

    def __init__(self, wall: Any) -> None:
        self._wall = wall

    # ------------------------------------------------------------------
    # Hosted: google-genai SDK (Gemini / Gemma on Google AI / Vertex)
    # ------------------------------------------------------------------
    def wrap_client(self, client: Any) -> Any:
        """Wrap a ``google.genai.Client`` (sync or async)."""
        return _GenAIClientProxy(client, self._wall)

    # ------------------------------------------------------------------
    # Local: transformers pipeline
    # ------------------------------------------------------------------
    def wrap_pipeline(self, pipe: Any) -> "_TransformersPipelineProxy":
        return _TransformersPipelineProxy(pipe, self._wall)


# ----------------------------------------------------------------------
# Hosted client proxy — works for both sync and async genai surfaces
# ----------------------------------------------------------------------
class _GenAIClientProxy:
    def __init__(self, client: Any, wall: Any) -> None:
        self._client = client
        self._wall = wall

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._client, name)
        if name == "models":
            return _GenAIModelsProxy(attr, self._wall)
        if name == "aio":
            return _GenAIAioProxy(attr, self._wall)
        return attr


class _GenAIModelsProxy:
    def __init__(self, models: Any, wall: Any) -> None:
        self._models = models
        self._wall = wall

    def generate_content(self, *, model: str, contents: Any, **kwargs: Any) -> Any:
        ctx = get_current_context()
        messages = _genai_to_messages(contents)
        if ctx is not None:
            # Run pre-flight check synchronously by spinning a small loop.
            asyncio.run(self._wall.check_messages(messages, ctx))
        response = self._models.generate_content(model=model, contents=contents, **kwargs)
        return response

    def __getattr__(self, name: str) -> Any:
        return getattr(self._models, name)


class _GenAIAioProxy:
    def __init__(self, aio: Any, wall: Any) -> None:
        self._aio = aio
        self._wall = wall

    @property
    def models(self) -> "_GenAIAioModelsProxy":
        return _GenAIAioModelsProxy(self._aio.models, self._wall)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._aio, name)


class _GenAIAioModelsProxy:
    def __init__(self, models: Any, wall: Any) -> None:
        self._models = models
        self._wall = wall

    async def generate_content(self, *, model: str, contents: Any, **kwargs: Any) -> Any:
        ctx = get_current_context()
        messages = _genai_to_messages(contents)
        if ctx is not None:
            await self._wall.check_messages(messages, ctx)
        response = await self._models.generate_content(model=model, contents=contents, **kwargs)
        return response

    def __getattr__(self, name: str) -> Any:
        return getattr(self._models, name)


def _genai_to_messages(contents: Any) -> list[dict]:
    """Best-effort conversion of genai ``contents`` to OpenAI-style messages.

    google-genai accepts plain strings, list[str], list[Content], or list[dict].
    We collapse to a uniform ``[{"role": "user", "content": str}]`` shape so
    the interceptor chain can scan it.
    """
    if isinstance(contents, str):
        return [{"role": "user", "content": contents}]
    if isinstance(contents, list):
        out: list[dict] = []
        for item in contents:
            if isinstance(item, str):
                out.append({"role": "user", "content": item})
            elif isinstance(item, dict):
                role = item.get("role", "user")
                parts = item.get("parts") or item.get("content")
                if isinstance(parts, list):
                    text = " ".join(
                        p.get("text", "") if isinstance(p, dict) else str(p)
                        for p in parts
                    )
                else:
                    text = str(parts or "")
                out.append({"role": role, "content": text})
            else:
                out.append({"role": "user", "content": str(item)})
        return out
    return [{"role": "user", "content": str(contents)}]


# ----------------------------------------------------------------------
# Local transformers pipeline proxy
# ----------------------------------------------------------------------
class _TransformersPipelineProxy:
    """Callable wrapper around ``transformers.pipeline`` that pre-scans the
    user prompt before forwarding it to the model.  Designed for Gemma 3
    instruct variants but works with any text-generation pipeline.
    """

    def __init__(self, pipeline: Any, wall: Any) -> None:
        self._pipeline = pipeline
        self._wall = wall

    async def __call__(self, prompt: str | list[dict], **kwargs: Any) -> Any:
        ctx = get_current_context()
        messages = (
            prompt if isinstance(prompt, list)
            else [{"role": "user", "content": prompt}]
        )
        if ctx is not None:
            await self._wall.check_messages(messages, ctx)
        # Pipelines are sync; run in a thread so we don't block the loop.
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None, lambda: self._pipeline(prompt, **kwargs)
        )

    def __getattr__(self, name: str) -> Any:
        return getattr(self._pipeline, name)


__all__ = ["GemmaWall", "is_gemma_model", "GEMMA_MODELS"]
