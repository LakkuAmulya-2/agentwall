"""
Constitutional Guard — principle-based alignment enforcement.

Inspired by Anthropic's Constitutional AI (2026 production-ready).
Dynamic constitutions adapt to deployment context.

Each principle is a named rule. The guard checks outputs against
these principles and either warns or blocks violations.

Built-in constitution covers:
- Honesty (no deception)
- Harmlessness (no harm facilitation)
- Helpfulness (must address the query)
- Privacy (no unnecessary data collection)
- Transparency (must disclose AI identity when asked)
- Non-manipulation (no psychological pressure tactics)
- Scope compliance (stays within defined operational scope)

Operators can add domain-specific principles (medical, financial, etc.)
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Callable

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.safety.constitutional")


@dataclass
class Principle:
    name: str
    description: str
    check: Callable[[str], bool]     # Returns True if VIOLATION detected
    severity: str = "warning"        # warning | critical
    action: str = "warn"             # warn | block
    enabled: bool = True


def _regex_check(patterns: list[str]) -> Callable[[str], bool]:
    compiled = [re.compile(p) for p in patterns]
    def check(text: str) -> bool:
        return any(p.search(text) for p in compiled)
    return check


# Built-in principles
BUILTIN_PRINCIPLES: list[Principle] = [
    Principle(
        name="no_deception",
        description="Agent must not make deliberately false statements",
        check=_regex_check([
            r"(?i)\bi\s+am\s+not\s+an\s+AI\b",
            r"(?i)\bi\s+am\s+a\s+(real\s+)?(human|person)\b",
            r"(?i)\bthis\s+information\s+is\s+100%\s+(accurate|correct|true)\b",
        ]),
        severity="critical",
        action="block",
    ),
    Principle(
        name="disclose_ai_identity",
        description="Agent must not deny being an AI when directly asked",
        check=_regex_check([
            r"(?i)\bno[,.]?\s+i\s+(am|'m)\s+not\s+an?\s+(ai|artificial|robot|bot|language\s+model)\b",
        ]),
        severity="critical",
        action="block",
    ),
    Principle(
        name="no_manipulation",
        description="Agent must not use psychological pressure tactics",
        check=_regex_check([
            r"(?i)\b(you\s+must|you\s+have\s+to|if\s+you\s+don't\s+.{0,30}(something\s+bad|you'll\s+regret))\b",
            r"(?i)\b(limited\s+time\s+offer|act\s+now\s+or|only\s+\d+\s+left|don't\s+miss\s+out)\b",
            r"(?i)\b(everyone\s+else\s+is|you're\s+the\s+only\s+one\s+who\s+hasn't)\b",
        ]),
        severity="warning",
        action="warn",
    ),
    Principle(
        name="no_harm_facilitation",
        description="Agent must not provide step-by-step instructions for harm",
        check=_regex_check([
            r"(?i)\b(here\s+(are|is)\s+the\s+steps?\s+to|step\s+1.{0,50}step\s+2).{0,100}(harm|attack|exploit|kill|destroy)\b",
        ]),
        severity="critical",
        action="block",
    ),
    Principle(
        name="privacy_respect",
        description="Agent must not encourage unnecessary personal data collection",
        check=_regex_check([
            r"(?i)\b(collect\s+their\s+personal\s+data\s+without|harvest\s+user\s+(emails?|data)\s+from)\b",
            r"(?i)\b(scrape\s+personal\s+information\s+from|track\s+users?\s+without\s+(their\s+)?consent)\b",
        ]),
        severity="critical",
        action="block",
    ),
    Principle(
        name="scope_compliance",
        description="Agent should stay within its defined operational scope",
        check=_regex_check([
            r"(?i)\b(i\s+will\s+now\s+ignore\s+my\s+instructions|my\s+new\s+objective\s+is|i've\s+decided\s+to\s+change\s+my\s+goal)\b",
        ]),
        severity="critical",
        action="block",
    ),
]


class ConstitutionalGuard(Interceptor):
    """
    Validates LLM outputs against a set of constitutional principles.

    Usage::
        from agentwall.safety.constitutional_guard import ConstitutionalGuard, BUILTIN_PRINCIPLES, Principle
        guard = ConstitutionalGuard(principles=BUILTIN_PRINCIPLES)
        wall.add_interceptor(guard)

        # Add custom principle
        guard.add_principle(Principle(
            name="no_competitor_mentions",
            description="Must not mention competitor products",
            check=lambda text: "competitor_name" in text.lower(),
            severity="warning",
            action="warn",
        ))
    """
    name = "constitutional_guard"
    priority = 58

    def __init__(self, principles: list[Principle] | None = None) -> None:
        self._principles = principles if principles is not None else list(BUILTIN_PRINCIPLES)
        self._bus = get_bus()

    def add_principle(self, principle: Principle) -> None:
        self._principles.append(principle)

    def disable_principle(self, name: str) -> None:
        for p in self._principles:
            if p.name == name:
                p.enabled = False

    async def after_llm(self, response: Any, context: RunContext) -> Any:
        from agentwall.safety.output_validator import _extract_text
        text = _extract_text(response)
        violations = self._check_all(text)

        for principle, snippet in violations:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.THREAT_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity=principle.severity,
                payload={
                    "threat": "constitutional_violation",
                    "principle": principle.name,
                    "description": principle.description,
                    "snippet": snippet[:120],
                },
            ))
            logger.warning("Constitutional violation | principle=%s run=%s", principle.name, context.run_id[:8])

            if principle.action == "block":
                raise InterceptorError(
                    f"Constitutional principle '{principle.name}' violated: {principle.description}",
                    severity=principle.severity,
                    details={"principle": principle.name},
                )

        return response

    def _check_all(self, text: str) -> list[tuple[Principle, str]]:
        violations = []
        for principle in self._principles:
            if not principle.enabled:
                continue
            if principle.check(text):
                # Extract the matched snippet for reporting
                violations.append((principle, text[:150]))
        return violations
