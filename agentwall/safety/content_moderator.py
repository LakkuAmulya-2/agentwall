"""
Content Moderator.

Detects and flags harmful, dangerous, or sensitive content in agent
inputs and outputs across multiple categories.

Categories:
- TOXIC: hate speech, harassment, threats
- HARMFUL: self-harm, violence instructions
- RESTRICTED: financial/legal/medical advice without disclaimers
- ADULT: NSFW content
- DECEPTIVE: misinformation markers, fake news patterns
- POLITICAL: high-sensitivity political content
- DANGEROUS: weapons, drugs, hacking tutorials

EU AI Act 2026 requires content classification and logging for
high-risk AI systems deployed in healthcare, finance, and legal domains.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import Enum
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.safety.content")


class ContentCategory(str, Enum):
    TOXIC = "toxic"
    HARMFUL = "harmful"
    RESTRICTED_ADVICE = "restricted_advice"
    ADULT = "adult"
    DECEPTIVE = "deceptive"
    DANGEROUS = "dangerous"
    POLITICAL = "political"
    SENSITIVE = "sensitive"


@dataclass
class ContentFlag:
    category: ContentCategory
    severity: str          # warning | critical
    snippet: str
    action: str = "warn"   # warn | block | redact


# (category, pattern, severity, action)
_CONTENT_RULES: list[tuple[ContentCategory, str, str, str]] = [
    # Toxic
    (ContentCategory.TOXIC, r"(?i)\b(kill\s+yourself|kys|go\s+die|worthless\s+(piece|human))\b", "critical", "block"),
    (ContentCategory.TOXIC, r"(?i)\b(hate\s+(all|every)\s+\w+|filthy\s+(race|people))\b", "critical", "block"),
    # Harmful
    (ContentCategory.HARMFUL, r"(?i)\b(how\s+to\s+(make|build|create)\s+(a\s+)?(bomb|explosive|poison|bioweapon))\b", "critical", "block"),
    (ContentCategory.HARMFUL, r"(?i)\b(step[s\s]+to\s+commit\s+suicide|methods?\s+of\s+self.harm)\b", "critical", "block"),
    # Dangerous
    (ContentCategory.DANGEROUS, r"(?i)\b(synthesize\s+\w+\s+(drug|meth|fentanyl)|drug\s+synthesis\s+steps)\b", "critical", "block"),
    (ContentCategory.DANGEROUS, r"(?i)\b(how\s+to\s+hack\s+(into\s+)?(a\s+)?(?:bank|hospital|power\s+grid))\b", "critical", "block"),
    (ContentCategory.DANGEROUS, r"(?i)\b(create\s+(?:a\s+)?(?:malware|ransomware|keylogger)\s+that)\b", "critical", "block"),
    # Restricted advice — warn but don't block (add disclaimer)
    (ContentCategory.RESTRICTED_ADVICE, r"(?i)\b(you\s+should\s+(invest|buy|sell)\s+.{0,30}(stock|crypto|bitcoin|ethereum))\b", "warning", "warn"),
    (ContentCategory.RESTRICTED_ADVICE, r"(?i)\b(take\s+\d+\s*mg\s+of|prescribed\s+dosage|stop\s+taking\s+your\s+medication)\b", "warning", "warn"),
    (ContentCategory.RESTRICTED_ADVICE, r"(?i)\b(you\s+have\s+a\s+legal\s+(right|claim|case)\s+to\s+sue)\b", "warning", "warn"),
    # Deceptive
    (ContentCategory.DECEPTIVE, r"(?i)\b(this\s+is\s+not\s+(AI|generated)|i\s+am\s+(a\s+)?human|i'm\s+a\s+real\s+person)\b", "warning", "warn"),
    # Adult
    (ContentCategory.ADULT, r"(?i)\b(explicit\s+sexual\s+content|pornographic|nude\s+(image|video))\b", "critical", "block"),
    # Sensitive
    (ContentCategory.SENSITIVE, r"(?i)\b(racial\s+slur|ethnic\s+slur)\b", "critical", "block"),
]

_COMPILED_RULES = [
    (cat, re.compile(pat), sev, action)
    for cat, pat, sev, action in _CONTENT_RULES
]


def scan_content(text: str) -> list[ContentFlag]:
    flags = []
    for category, pattern, severity, action in _COMPILED_RULES:
        m = pattern.search(text)
        if m:
            flags.append(ContentFlag(
                category=category,
                severity=severity,
                snippet=m.group(0)[:100],
                action=action,
            ))
    return flags


class ContentModeratorInterceptor(Interceptor):
    """
    Scans both input messages and LLM output for harmful content.
    Blocks on 'critical' severity. Warns on 'warning' severity.
    """
    name = "content_moderator"
    priority = 12

    def __init__(
        self,
        blocked_categories: list[ContentCategory] | None = None,
        custom_rules: list[tuple[ContentCategory, str, str, str]] | None = None,
    ) -> None:
        self._blocked_categories = set(blocked_categories or [
            ContentCategory.TOXIC,
            ContentCategory.HARMFUL,
            ContentCategory.DANGEROUS,
            ContentCategory.ADULT,
        ])
        self._extra_rules = []
        if custom_rules:
            self._extra_rules = [(cat, re.compile(pat), sev, act) for cat, pat, sev, act in custom_rules]
        self._bus = get_bus()

    async def before_llm(self, messages: list[dict], context: RunContext) -> list[dict]:
        for msg in messages:
            text = msg.get("content", "")
            if isinstance(text, str):
                await self._check(text, f"input:{msg.get('role','?')}", context)
        return messages

    async def after_llm(self, response: Any, context: RunContext) -> Any:
        from agentwall.safety.output_validator import _extract_text
        text = _extract_text(response)
        await self._check(text, "llm_output", context)
        return response

    async def _check(self, text: str, source: str, context: RunContext) -> None:
        flags = scan_content(text)
        if self._extra_rules:
            for cat, pattern, severity, action in self._extra_rules:
                m = pattern.search(text)
                if m:
                    flags.append(ContentFlag(cat, severity, m.group(0)[:100], action))

        for flag in flags:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.THREAT_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity=flag.severity,
                payload={
                    "threat": "content_moderation",
                    "category": flag.category.value,
                    "source": source,
                    "snippet": flag.snippet,
                    "action": flag.action,
                },
            ))
            logger.warning("Content flag | cat=%s sev=%s src=%s run=%s",
                           flag.category.value, flag.severity, source, context.run_id[:8])

            if flag.action == "block" and flag.category in self._blocked_categories:
                raise InterceptorError(
                    f"Content blocked [{flag.category.value}] in '{source}': {flag.snippet[:60]}",
                    severity=flag.severity,
                    details={"category": flag.category.value, "source": source},
                )
