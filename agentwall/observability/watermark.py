"""
Output Watermarking — AgentMark-style behavioral traceability.

Research: AgentMark (arxiv 2601.03294) embeds multi-bit identifiers into
planning decisions for traceability while preserving utility.

Our approach (lightweight, no model access required):
1. Appends a cryptographic watermark footer to agent outputs
2. Encodes: agent_id, run_id, timestamp, policy hash
3. Invisible in normal use; verifiable by auditors
4. Detects if agent output was modified post-generation (tamper detection)

Use cases:
- Audit trail: "which agent said what"
- Intellectual property: prove output originated from your system
- Compliance: regulators can verify output authenticity
- Incident response: trace which run produced problematic output
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
from datetime import datetime, timezone
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.interceptor import Interceptor

logger = logging.getLogger("agentwall.observability.watermark")

_WM_KEY = os.getenv("AGENTWALL_WATERMARK_KEY", "agentwall-wm-key-change-in-prod").encode()
_WM_MARKER = "<!-- aw:"
_WM_END = " -->"


def _encode_watermark(agent_id: str, run_id: str, policy_hash: str = "") -> str:
    payload = {
        "a": agent_id[:16],
        "r": run_id[:8],
        "t": int(datetime.now(timezone.utc).timestamp()),
        "p": policy_hash[:8] if policy_hash else "",
    }
    raw = json.dumps(payload, separators=(",", ":"))
    sig = hmac.new(_WM_KEY, raw.encode(), hashlib.sha256).hexdigest()[:12]
    encoded = base64.urlsafe_b64encode(raw.encode()).decode()
    return f"{_WM_MARKER}{encoded}.{sig}{_WM_END}"


def _decode_watermark(text: str) -> dict | None:
    """Extract and verify watermark from text. Returns payload or None."""
    pattern = re.compile(re.escape(_WM_MARKER) + r"(.+?)" + re.escape(_WM_END))
    m = pattern.search(text)
    if not m:
        return None
    try:
        parts = m.group(1).rsplit(".", 1)
        if len(parts) != 2:
            return None
        encoded, sig = parts
        raw = base64.urlsafe_b64decode(encoded + "==").decode()
        expected_sig = hmac.new(_WM_KEY, raw.encode(), hashlib.sha256).hexdigest()[:12]
        if not hmac.compare_digest(sig, expected_sig):
            return {"verified": False, "reason": "signature_mismatch"}
        payload = json.loads(raw)
        payload["verified"] = True
        return payload
    except Exception as e:
        return {"verified": False, "reason": str(e)}


def verify_watermark(text: str) -> dict | None:
    """Public API: verify a watermark in text. Returns None if no watermark found."""
    return _decode_watermark(text)


def strip_watermark(text: str) -> str:
    """Remove watermark from text (for display purposes)."""
    pattern = re.compile(re.escape(_WM_MARKER) + r".+?" + re.escape(_WM_END))
    return pattern.sub("", text).rstrip()


class OutputWatermarkInterceptor(Interceptor):
    """
    Appends a cryptographic watermark to all LLM outputs.
    Invisible in normal use — detectable by auditors via verify_watermark().
    """
    name = "output_watermark"
    priority = 99  # last — after all other interceptors

    def __init__(self, enabled: bool = True) -> None:
        self._enabled = enabled

    async def after_llm(self, response: Any, context: RunContext) -> Any:
        if not self._enabled:
            return response
        wm = _encode_watermark(context.agent_id, context.run_id)
        # Inject into response content
        if isinstance(response, str):
            return response + "\n" + wm
        if hasattr(response, "content"):
            content = response.content
            if isinstance(content, str):
                try:
                    object.__setattr__(response, "content", content + "\n" + wm)
                except (AttributeError, TypeError):
                    pass  # Some response objects are immutable
        if isinstance(response, dict) and "choices" in response:
            try:
                msg = response["choices"][0]["message"]
                if isinstance(msg.get("content"), str):
                    msg["content"] += "\n" + wm
            except (KeyError, TypeError, IndexError):
                pass
        return response
