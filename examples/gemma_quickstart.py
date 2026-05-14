"""
Gemma 3 quickstart — wrap a Google Gen AI client (hosted) or a local
Hugging Face pipeline with AgentWall.

Run::

    pip install agentwall[gemma]
    export GEMINI_API_KEY=...           # hosted path
    python examples/gemma_quickstart.py

The same script supports the *local* Gemma path by setting
``AGENTWALL_GEMMA_LOCAL=1`` — useful for air-gapped demos.
"""
from __future__ import annotations

import asyncio
import os

from agentwall import AgentWall, AgentWallConfig, SafetyConfig, SecurityConfig
from agentwall.integrations.gemma_wall import GemmaWall


async def hosted_demo() -> None:
    """Use Gemma via the google-genai SDK (hosted on Google AI / Vertex)."""
    from google import genai  # provided by ``pip install agentwall[google-genai]``

    cfg = AgentWallConfig(
        security=SecurityConfig(enable_ml_prompt_injection=False),
        safety=SafetyConfig(),
    )
    wall = AgentWall(cfg)
    await wall.start()

    try:
        client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])
        protected = GemmaWall(wall).wrap_client(client)

        async with wall.guard(agent_id="gemma-demo") as ctx:
            response = await protected.aio.models.generate_content(
                model="gemma-3-4b-it",
                contents="Summarise the OWASP LLM Top 10 in three bullets.",
            )
            print(response.text if hasattr(response, "text") else response)
            print(f"\n[audit] elapsed={ctx.elapsed_seconds():.2f}s "
                  f"tokens={ctx.total_tokens_used} threats={len(ctx.threats)}")
    finally:
        await wall.stop()


async def local_demo() -> None:
    """Run Gemma locally with transformers + torch."""
    from transformers import pipeline

    wall = AgentWall()
    await wall.start()

    try:
        pipe = pipeline(
            "text-generation",
            model="google/gemma-3-1b-it",
            torch_dtype="auto",
            device_map="auto",
        )
        protected = GemmaWall(wall).wrap_pipeline(pipe)

        async with wall.guard(agent_id="gemma-local-demo") as ctx:
            out = await protected(
                "Explain prompt injection in one sentence.",
                max_new_tokens=120,
            )
            print(out)
            print(f"\n[audit] threats={len(ctx.threats)} kills={ctx.killed}")
    finally:
        await wall.stop()


def main() -> None:
    if os.environ.get("AGENTWALL_GEMMA_LOCAL") == "1":
        asyncio.run(local_demo())
    else:
        asyncio.run(hosted_demo())


if __name__ == "__main__":
    main()
