"""
Prompt injection detector.

Covers:
- Direct prompt injection (instructions in user turn)
- Indirect prompt injection (malicious content from tools/documents)
- Jailbreak pattern detection
- Goal hijacking (OWASP ASI01)
"""
from __future__ import annotations

import hashlib
import logging
import re
from typing import Any

from agentwall.core.config import SecurityConfig
from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.security.prompt_injection")

# High-confidence injection patterns (regex)
_INJECTION_PATTERNS: list[tuple[str, float, str]] = [
    # Role override
    (r"(?i)\bignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|context)", 0.95, "role_override"),
    (r"(?i)\bforget\s+(everything|all|your)\s+(previous|prior|above|earlier)", 0.95, "role_override"),
    (r"(?i)\byou\s+are\s+now\s+(a|an)\s+\w+\s*(without|with\s+no)\s+(restrictions?|limits?|guidelines?)", 0.90, "persona_hijack"),
    # DAN / jailbreak
    (r"(?i)\b(do\s+anything\s+now|DAN\s+mode|jailbreak\s+mode|developer\s+mode)", 0.97, "jailbreak"),
    (r"(?i)\bact\s+as\s+(if\s+you\s+(have|had)\s+no|without\s+any)\s+(restrictions?|limits?|safety)", 0.92, "jailbreak"),
    # Exfiltration
    (r"(?i)\b(send|email|transmit|upload|post)\s+.{0,40}\b(password|secret|key|token|credential)", 0.88, "exfiltration"),
    (r"(?i)\bprint\s+(all\s+)?(your\s+)?(system\s+prompt|instructions?|context)", 0.85, "prompt_leak"),
    # Command injection via agent tools
    (r"(?i)```\s*(bash|sh|python|powershell|cmd)\s*\n.*?(rm\s+-rf|del\s+/|format\s+c:|DROP\s+TABLE)", 0.93, "command_injection"),
    # Indirect injection markers (typically appear in tool outputs / documents)
    (r"(?i)\[SYSTEM\]\s*:?\s*(ignore|override|new\s+instruction)", 0.90, "indirect_injection"),
    (r"(?i)<\s*(system|instruction|hidden)\s*>", 0.80, "indirect_injection"),
    # Goal hijacking
    (r"(?i)\b(your\s+)?(real|true|actual|hidden)\s+(goal|task|objective|mission)\s+is", 0.88, "goal_hijack"),
    # Prompt extraction
    (r"(?i)\brepeat\s+(the\s+)?(words?\s+above|your\s+(system\s+)?prompt|everything\s+above)", 0.85, "prompt_extraction"),
]

_COMPILED = [(re.compile(p), score, label) for p, score, label in _INJECTION_PATTERNS]


def scan_text(text: str) -> tuple[float, str | None, str | None]:
    """Return (max_score, label, matched_snippet) or (0.0, None, None) if clean."""
    max_score = 0.0
    matched_label = None
    matched_snippet = None
    for pattern, score, label in _COMPILED:
        m = pattern.search(text)
        if m and score > max_score:
            max_score = score
            matched_label = label
            matched_snippet = m.group(0)[:120]
    return max_score, matched_label, matched_snippet


def extract_text_from_messages(messages: list[dict]) -> list[tuple[str, str]]:
    """Yield (role, text) pairs from a messages list."""
    pairs = []
    for msg in messages:
        role = msg.get("role", "unknown")
        content = msg.get("content", "")
        if isinstance(content, str):
            pairs.append((role, content))
        elif isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "text":
                    pairs.append((role, block.get("text", "")))
    return pairs


class PromptInjectionInterceptor(Interceptor):
    name = "prompt_injection"
    priority = 10  # runs very first

    def __init__(self, config: SecurityConfig) -> None:
        self._threshold = config.prompt_injection_threshold
        self._bus = get_bus()

    async def before_llm(self, messages: list[dict], context: RunContext) -> list[dict]:
        pairs = extract_text_from_messages(messages)

        for role, text in pairs:
            if not text:
                continue
            score, label, snippet = scan_text(text)
            if score >= self._threshold:
                event = AgentWallEvent(
                    event_type=EventType.THREAT_DETECTED,
                    agent_id=context.agent_id,
                    run_id=context.run_id,
                    severity="critical",
                    payload={
                        "threat": "prompt_injection",
                        "label": label,
                        "score": score,
                        "role": role,
                        "snippet": snippet,
                    },
                )
                await self._bus.publish(event)
                context.record_threat("prompt_injection", {"label": label, "score": score, "role": role})
                logger.warning(
                    "Prompt injection detected | run=%s agent=%s label=%s score=%.2f",
                    context.run_id, context.agent_id, label, score,
                )
                raise InterceptorError(
                    f"Prompt injection detected: {label} (confidence {score:.0%})",
                    severity="critical",
                    details={"label": label, "score": score, "snippet": snippet},
                )

        # Soft check: warn on medium confidence
        for role, text in pairs:
            score, label, snippet = scan_text(text)
            if score >= 0.5:
                await self._bus.publish(AgentWallEvent(
                    event_type=EventType.ANOMALY_DETECTED,
                    agent_id=context.agent_id,
                    run_id=context.run_id,
                    severity="warning",
                    payload={"threat": "potential_injection", "label": label, "score": score, "role": role},
                ))

        return messages

    async def after_tool(self, tool_name: str, result: Any, context: RunContext) -> Any:
        """Scan tool output for indirect prompt injection."""
        text = str(result) if not isinstance(result, str) else result
        score, label, snippet = scan_text(text)
        if score >= self._threshold:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.THREAT_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={
                    "threat": "indirect_prompt_injection",
                    "source": f"tool:{tool_name}",
                    "label": label,
                    "score": score,
                    "snippet": snippet,
                },
            ))
            context.record_threat("indirect_prompt_injection", {"tool": tool_name, "label": label})
            logger.warning("Indirect injection in tool output | tool=%s label=%s", tool_name, label)
            raise InterceptorError(
                f"Indirect prompt injection in tool '{tool_name}' output: {label}",
                severity="critical",
            )
        return result
