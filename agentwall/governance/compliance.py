"""
Compliance checker — GDPR, HIPAA, SOC2 signal detection.

Flags data processing operations that may require compliance review.
Does NOT replace legal counsel — surfaces signals for human review.
"""
from __future__ import annotations

import logging
import re
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus

logger = logging.getLogger("agentwall.governance.compliance")

_HIPAA_PHI_PATTERNS = [
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "SSN"),
    (re.compile(r"(?i)\b(diagnosis|prognosis|treatment|prescription|medication|patient\s+id)\b"), "medical_info"),
    (re.compile(r"(?i)\b(mrn|medical\s+record)\b"), "mrn"),
    (re.compile(r"(?i)\b(date\s+of\s+birth|dob|birthdate)\b"), "dob"),
]

_GDPR_PATTERNS = [
    (re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "email"),
    (re.compile(r"(?i)\b(ip\s+address|user\s+id|customer\s+id|tracking\s+id)\b"), "identifier"),
    (re.compile(r"(?i)\b(location|gps|latitude|longitude|geolocation)\b"), "location"),
    (re.compile(r"(?i)\b(biometric|fingerprint|facial\s+recognition)\b"), "biometric"),
]


def check_gdpr(text: str) -> list[str]:
    return [label for pattern, label in _GDPR_PATTERNS if pattern.search(text)]


def check_hipaa(text: str) -> list[str]:
    return [label for pattern, label in _HIPAA_PHI_PATTERNS if pattern.search(text)]


class ComplianceChecker:
    def __init__(self, standards: list[str] | None = None) -> None:
        self._standards = set(s.lower() for s in (standards or ["gdpr"]))
        self._bus = get_bus()

    async def scan(self, text: str, context: RunContext, source: str = "unknown") -> None:
        flags = []
        if "gdpr" in self._standards:
            hits = check_gdpr(text)
            if hits:
                flags.append({"standard": "GDPR", "categories": hits})
        if "hipaa" in self._standards:
            hits = check_hipaa(text)
            if hits:
                flags.append({"standard": "HIPAA", "categories": hits})

        if flags:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.COMPLIANCE_FLAG,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="warning",
                payload={"source": source, "flags": flags},
            ))
            logger.warning("Compliance flag | run=%s source=%s flags=%s", context.run_id, source, flags)
