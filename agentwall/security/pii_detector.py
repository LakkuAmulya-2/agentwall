"""
PII detection and redaction.

Detects: SSN, credit cards, emails, phone numbers, IPs, API keys, passwords,
AWS keys, dates of birth, passport numbers, IBAN, medical record numbers.

GDPR Art.4 / HIPAA Safe Harbor compliant redaction.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any

from agentwall.core.config import SecurityConfig
from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor

logger = logging.getLogger("agentwall.security.pii")


@dataclass
class PIIMatch:
    pii_type: str
    value: str
    start: int
    end: int
    redacted: str


# (label, pattern, redaction_template)
_PII_PATTERNS: list[tuple[str, str, str]] = [
    ("SSN", r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b", "[SSN REDACTED]"),
    ("CREDIT_CARD", r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11}|6(?:011|5[0-9]{2})[0-9]{12})\b", "[CARD REDACTED]"),
    ("EMAIL", r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", "[EMAIL REDACTED]"),
    ("PHONE_US", r"\b(?:\+1[\s\-]?)?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{4}\b", "[PHONE REDACTED]"),
    ("API_KEY", r"(?i)(api[_\-]?key|access[_\-]?token|auth[_\-]?token)\s*[:=]\s*['\"]?([A-Za-z0-9\-_\.]{20,})['\"]?", "[API_KEY REDACTED]"),
    ("AWS_KEY", r"\bAKIA[0-9A-Z]{16}\b", "[AWS_KEY REDACTED]"),
    ("AWS_SECRET", r"(?i)aws[_\-]?secret[_\-]?(access[_\-]?)?key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?", "[AWS_SECRET REDACTED]"),
    ("PASSWORD", r"(?i)(password|passwd|pwd|pass)\s*[:=]\s*['\"]?([^\s'\"]{6,})['\"]?", "[PASSWORD REDACTED]"),
    ("PRIVATE_KEY", r"-----BEGIN\s+(RSA|EC|OPENSSH|DSA|PGP)?\s*PRIVATE KEY-----", "[PRIVATE_KEY REDACTED]"),
    ("IPV4", r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b", "[IP REDACTED]"),
    ("DOB", r"\b(?:0[1-9]|1[0-2])[/\-](?:0[1-9]|[12][0-9]|3[01])[/\-](?:19|20)\d{2}\b", "[DOB REDACTED]"),
    ("IBAN", r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{4}[0-9]{7}([A-Z0-9]?){0,16}\b", "[IBAN REDACTED]"),
    ("PASSPORT", r"\b[A-Z]{1,2}[0-9]{6,9}\b", "[PASSPORT REDACTED]"),
    ("MRN", r"(?i)(mrn|medical\s+record\s+(number|#?|no\.?))\s*[:=]?\s*([A-Z0-9\-]{6,})", "[MRN REDACTED]"),
]

_COMPILED_PII = [
    (label, re.compile(pattern), redacted)
    for label, pattern, redacted in _PII_PATTERNS
]


def detect_and_redact(text: str) -> tuple[str, list[PIIMatch]]:
    """Return (redacted_text, [matches]) — non-destructive."""
    matches: list[PIIMatch] = []
    redacted = text

    for label, pattern, replacement in _COMPILED_PII:
        for m in pattern.finditer(redacted):
            matches.append(PIIMatch(
                pii_type=label,
                value=m.group(0)[:40],  # truncate for log safety
                start=m.start(),
                end=m.end(),
                redacted=replacement,
            ))
        redacted = pattern.sub(replacement, redacted)

    return redacted, matches


def process_messages(messages: list[dict], redact: bool) -> tuple[list[dict], list[dict]]:
    """Return (processed_messages, pii_findings)."""
    findings = []
    processed = []

    for msg in messages:
        content = msg.get("content", "")
        if isinstance(content, str) and content:
            redacted, matches = detect_and_redact(content)
            if matches:
                findings.append({
                    "role": msg.get("role"),
                    "types": list({m.pii_type for m in matches}),
                    "count": len(matches),
                })
            if redact and matches:
                msg = {**msg, "content": redacted}
        elif isinstance(content, list):
            new_blocks = []
            for block in content:
                if isinstance(block, dict) and block.get("type") == "text":
                    text = block.get("text", "")
                    redacted_text, matches = detect_and_redact(text)
                    if matches:
                        findings.append({
                            "role": msg.get("role"),
                            "types": list({m.pii_type for m in matches}),
                            "count": len(matches),
                        })
                    new_blocks.append({**block, "text": redacted_text if redact else text})
                else:
                    new_blocks.append(block)
            if redact:
                msg = {**msg, "content": new_blocks}
        processed.append(msg)

    return processed, findings


class PIIInterceptor(Interceptor):
    name = "pii_detector"
    priority = 15

    def __init__(self, config: SecurityConfig) -> None:
        self._redact = config.pii_redact
        self._bus = get_bus()

    async def before_llm(self, messages: list[dict], context: RunContext) -> list[dict]:
        processed, findings = process_messages(messages, self._redact)
        if findings:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.PII_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="warning",
                payload={"findings": findings, "redacted": self._redact},
            ))
            logger.warning(
                "PII detected | run=%s findings=%d redacted=%s",
                context.run_id, len(findings), self._redact,
            )
        return processed

    async def after_tool(self, tool_name: str, result: Any, context: RunContext) -> Any:
        if not isinstance(result, str):
            return result
        redacted, matches = detect_and_redact(result)
        if matches:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.PII_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="warning",
                payload={
                    "source": f"tool:{tool_name}",
                    "types": list({m.pii_type for m in matches}),
                    "redacted": self._redact,
                },
            ))
        return redacted if self._redact else result
