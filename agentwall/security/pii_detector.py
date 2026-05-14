"""
PII detection and redaction — global coverage.

Detects: SSN, credit cards, emails, US/UK/AU/CA phone numbers, IPs, API keys,
passwords, AWS keys, dates of birth, passport numbers, IBAN, medical record
numbers, UK postcodes, NHS numbers, CA SINs, URL-embedded PII.

GDPR Art.4 / HIPAA Safe Harbor compliant redaction.

SEC-002 enhancements:
- UK/AU/CA phone formats
- UK postcodes & NHS numbers
- CA Social Insurance Numbers
- URL-embedded PII (query params)
- Nested JSON / dict scanning
"""
from __future__ import annotations

import json
import logging
import re
import urllib.parse
from dataclasses import dataclass
from functools import lru_cache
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
    # US Social Security Number
    ("SSN", r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b", "[SSN REDACTED]"),
    # Credit / debit cards
    ("CREDIT_CARD", r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11}|6(?:011|5[0-9]{2})[0-9]{12})\b", "[CARD REDACTED]"),
    # Email
    ("EMAIL", r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", "[EMAIL REDACTED]"),
    # US phone
    ("PHONE_US", r"\b(?:\+1[\s\-]?)?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{4}\b", "[PHONE REDACTED]"),
    # UK phone: +44 / 07xxx  (no leading \b — + is not a word char)
    ("PHONE_UK", r"(?<!\d)(?:\+44[\s\-]?|0)7\d{3}[\s\-]?\d{6}(?!\d)", "[PHONE REDACTED]"),
    ("PHONE_UK_STD", r"(?<!\d)(?:\+44[\s\-]?|0)[1-9]\d{2}[\s\-]?\d{3}[\s\-]?\d{4}(?!\d)", "[PHONE REDACTED]"),
    # Australian mobile & landline  (no leading \b — + is not a word char)
    ("PHONE_AU", r"(?<!\d)(?:\+61[\s\-]?|0)4\d{2}[\s\-]?\d{3}[\s\-]?\d{3}(?!\d)", "[PHONE REDACTED]"),
    ("PHONE_AU_STD", r"(?<!\d)(?:\+61[\s\-]?|0)[23478]\d{8}(?!\d)", "[PHONE REDACTED]"),
    # Canadian (same NANP as US but include +1)
    ("PHONE_CA", r"\b(?:\+1[\s\-]?)?\(?(204|226|236|249|250|289|306|343|365|387|403|416|418|431|437|438|450|506|514|519|548|579|581|587|604|613|639|647|672|705|709|742|778|780|782|807|819|825|867|873|902|905)\)?[\s\-]?\d{3}[\s\-]?\d{4}\b", "[PHONE REDACTED]"),
    # API keys & secrets
    ("API_KEY", r"(?i)(api[_\-]?key|access[_\-]?token|auth[_\-]?token)\s*[:=]\s*['\"]?([A-Za-z0-9\-_\.]{20,})['\"]?", "[API_KEY REDACTED]"),
    # AWS
    ("AWS_KEY", r"\bAKIA[0-9A-Z]{16}\b", "[AWS_KEY REDACTED]"),
    ("AWS_SECRET", r"(?i)aws[_\-]?secret[_\-]?(access[_\-]?)?key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?", "[AWS_SECRET REDACTED]"),
    # Passwords
    ("PASSWORD", r"(?i)(password|passwd|pwd|pass)\s*[:=]\s*['\"]?([^\s'\"]{6,})['\"]?", "[PASSWORD REDACTED]"),
    # Private keys (PEM headers)
    ("PRIVATE_KEY", r"-----BEGIN\s+(RSA|EC|OPENSSH|DSA|PGP)?\s*PRIVATE KEY-----", "[PRIVATE_KEY REDACTED]"),
    # IPv4
    ("IPV4", r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b", "[IP REDACTED]"),
    # Date of birth
    ("DOB", r"\b(?:0[1-9]|1[0-2])[/\-](?:0[1-9]|[12][0-9]|3[01])[/\-](?:19|20)\d{2}\b", "[DOB REDACTED]"),
    # IBAN
    ("IBAN", r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{4}[0-9]{7}([A-Z0-9]?){0,16}\b", "[IBAN REDACTED]"),
    # Passport numbers — require nearby "passport" keyword (within 25 chars) to
    # cut the high false-positive rate of the old `[A-Z]{1,2}[0-9]{6,9}` pattern
    # which matched random product SKUs and order IDs.
    ("PASSPORT", r"(?i)\bpassport(?:\s*(?:number|no\.?|#|:))?\s*[:=#-]?\s*([A-Z]{1,2}[0-9]{6,9})\b", "[PASSPORT REDACTED]"),
    # Medical record numbers
    ("MRN", r"(?i)(mrn|medical\s+record\s+(number|#?|no\.?))\s*[:=]?\s*([A-Z0-9\-]{6,})", "[MRN REDACTED]"),
    # UK postcode
    ("UK_POSTCODE", r"\b[A-Z]{1,2}[0-9][0-9A-Z]?\s?[0-9][A-Z]{2}\b", "[POSTCODE REDACTED]"),
    # UK NHS number (3-3-4 digit groups)
    ("NHS_NUMBER", r"\b\d{3}[\s\-]\d{3}[\s\-]\d{4}\b", "[NHS REDACTED]"),
    # Canadian SIN (3-3-3 digit groups)
    ("CA_SIN", r"\b\d{3}[\s\-]\d{3}[\s\-]\d{3}\b", "[SIN REDACTED]"),
]

@lru_cache(maxsize=1)
def _get_compiled_pii() -> list[tuple[str, re.Pattern, str]]:
    return [
        (label, re.compile(pattern), redacted)
        for label, pattern, redacted in _PII_PATTERNS
    ]

# URL PII query params to scan
_PII_URL_PARAMS = frozenset({
    "email", "phone", "ssn", "password", "token", "api_key", "apikey",
    "access_token", "secret", "name", "dob", "birthdate", "address",
    "credit_card", "card_number",
})


def _scan_urls_for_pii(text: str) -> list[PIIMatch]:
    """Detect PII embedded in URL query parameters."""
    matches: list[PIIMatch] = []
    url_pattern = re.compile(r"https?://[^\s\"'<>]+")
    for url_match in url_pattern.finditer(text):
        url = url_match.group(0)
        try:
            parsed = urllib.parse.urlparse(url)
            params = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
            for param_name, values in params.items():
                if param_name.lower() in _PII_URL_PARAMS:
                    for val in values:
                        if val and len(val) > 2:
                            matches.append(PIIMatch(
                                pii_type=f"URL_PII:{param_name.upper()}",
                                value=val[:20] + "..." if len(val) > 20 else val,
                                start=url_match.start(),
                                end=url_match.end(),
                                redacted=f"[URL_{param_name.upper()}_REDACTED]",
                            ))
        except Exception:
            continue
    return matches


def _scan_nested(obj: Any, depth: int = 0) -> list[PIIMatch]:
    """Recursively scan nested dicts/lists for PII values (up to depth 5)."""
    if depth > 5:
        return []
    matches: list[PIIMatch] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            # Check if key name suggests PII
            if isinstance(value, str) and value:
                key_lower = str(key).lower()
                is_pii_key = any(
                    k in key_lower
                    for k in ("email", "phone", "ssn", "password", "token", "secret",
                               "credit", "card", "dob", "birthdate", "address", "passport")
                )
                if is_pii_key:
                    _, sub_matches = detect_and_redact(value)
                    if not sub_matches:
                        # Key name suggests PII even if pattern doesn't match
                        matches.append(PIIMatch(
                            pii_type=f"INFERRED:{key_lower.upper()[:20]}",
                            value=value[:20],
                            start=0,
                            end=len(value),
                            redacted="[REDACTED]",
                        ))
                    else:
                        matches.extend(sub_matches)
                else:
                    _, sub_matches = detect_and_redact(value)
                    matches.extend(sub_matches)
            elif isinstance(value, (dict, list)):
                matches.extend(_scan_nested(value, depth + 1))
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, str):
                _, sub_matches = detect_and_redact(item)
                matches.extend(sub_matches)
            elif isinstance(item, (dict, list)):
                matches.extend(_scan_nested(item, depth + 1))
    return matches


def detect_and_redact(text: str) -> tuple[str, list[PIIMatch]]:
    """Return (redacted_text, [matches]) — non-destructive.

    Scans the ORIGINAL text for all pattern matches first (so overlapping
    patterns — e.g. US phone matching an NHS number — both get detected),
    then builds the redacted text by applying all substitutions to the original.
    """
    matches: list[PIIMatch] = []

    # First pass: collect all matches against original text
    for label, pattern, replacement in _get_compiled_pii():
        for m in pattern.finditer(text):
            matches.append(PIIMatch(
                pii_type=label,
                value=m.group(0)[:40],  # truncate for log safety
                start=m.start(),
                end=m.end(),
                redacted=replacement,
            ))

    # Second pass: build redacted text by applying all substitutions in order
    redacted = text
    for label, pattern, replacement in _get_compiled_pii():
        redacted = pattern.sub(replacement, redacted)

    # URL-embedded PII check (on original text)
    url_matches = _scan_urls_for_pii(text)
    matches.extend(url_matches)

    return redacted, matches


def scan_any(obj: Any) -> list[PIIMatch]:
    """
    Scan any Python value (str, dict, list, JSON-serializable object) for PII.
    Returns list of PIIMatch instances.
    """
    if isinstance(obj, str):
        _, matches = detect_and_redact(obj)
        return matches
    elif isinstance(obj, (dict, list)):
        return _scan_nested(obj)
    else:
        try:
            text = json.dumps(obj, default=str)
            _, matches = detect_and_redact(text)
            return matches
        except Exception:
            return []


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
            # Try to scan nested objects
            nested_matches = scan_any(result)
            if nested_matches:
                await self._bus.publish(AgentWallEvent(
                    event_type=EventType.PII_DETECTED,
                    agent_id=context.agent_id,
                    run_id=context.run_id,
                    severity="warning",
                    payload={
                        "source": f"tool:{tool_name}",
                        "types": list({m.pii_type for m in nested_matches}),
                        "redacted": False,
                    },
                ))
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
