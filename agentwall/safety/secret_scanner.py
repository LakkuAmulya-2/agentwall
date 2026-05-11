"""
Secret Scanner — detect hardcoded secrets in prompts, tool args, and outputs.

Prevents accidental exposure of credentials in agent pipelines.
Catches: API keys, tokens, passwords, private keys, connection strings,
cloud credentials, JWT tokens, database URLs with passwords.

Different from PII detector (which handles personal data).
This focuses on machine credentials and infrastructure secrets.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.safety.secrets")


@dataclass
class SecretMatch:
    secret_type: str
    snippet: str    # first 8 chars + *** for safety
    location: str


_SECRET_PATTERNS: list[tuple[str, str, str]] = [
    # Generic high-entropy strings labeled as secrets
    ("GENERIC_API_KEY",    r"(?i)(api[_\-]?key|apikey)\s*[=:]\s*['\"]?([A-Za-z0-9\-_\.]{20,})['\"]?", "warn"),
    ("BEARER_TOKEN",       r"(?i)bearer\s+([A-Za-z0-9\-_\.]{20,})", "warn"),
    ("AWS_ACCESS_KEY",     r"\bAKIA[0-9A-Z]{16}\b", "block"),
    ("AWS_SECRET",         r"(?i)aws[_\-]?secret[_\-]?access[_\-]?key\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?", "block"),
    ("GCP_SERVICE_ACCT",   r'"type":\s*"service_account"', "block"),
    ("GITHUB_TOKEN",       r"(?i)(ghp_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9]{36}", "block"),
    ("SLACK_TOKEN",        r"(?i)(xoxb|xoxp|xoxa|xoxr)-[0-9A-Za-z\-]+", "block"),
    ("STRIPE_KEY",         r"(?i)(sk_live|pk_live|rk_live)_[0-9a-zA-Z]{24}", "block"),
    ("OPENAI_KEY",         r"sk-[A-Za-z0-9]{48}", "block"),
    ("ANTHROPIC_KEY",      r"sk-ant-[A-Za-z0-9\-_]{90,}", "block"),
    ("PRIVATE_KEY",        r"-----BEGIN\s+(RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE KEY-----", "block"),
    ("JWT_TOKEN",          r"eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_.+/=]*", "warn"),
    ("DB_URL_WITH_PASS",   r"(?i)(postgres|mysql|mongodb|redis)://[^:]+:[^@]{6,}@", "block"),
    ("SENDGRID_KEY",       r"SG\.[A-Za-z0-9\-_]{22,}\.[A-Za-z0-9\-_]{43}", "block"),
    ("TWILIO_KEY",         r"(?i)(SK[0-9a-fA-F]{32}|AC[0-9a-fA-F]{32})", "warn"),
    ("AZURE_CONNECTION",   r"(?i)DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[^;]{20,}", "block"),
    ("HARDCODED_PASSWORD", r"(?i)(password|passwd|pwd)\s*[=:]\s*['\"]([^'\"\s]{8,})['\"]", "warn"),
]

_COMPILED_SECRETS = [(label, re.compile(pat), action) for label, pat, action in _SECRET_PATTERNS]


def scan_for_secrets(text: str) -> list[SecretMatch]:
    matches = []
    for label, pattern, action in _COMPILED_SECRETS:
        m = pattern.search(text)
        if m:
            raw = m.group(0)
            snippet = raw[:8] + "***" if len(raw) > 8 else "***"
            matches.append(SecretMatch(secret_type=label, snippet=snippet, location=action))
    return matches


class SecretScannerInterceptor(Interceptor):
    """
    Scans messages, tool args, and outputs for leaked secrets/credentials.
    """
    name = "secret_scanner"
    priority = 8   # very early — before anything processes the text

    def __init__(self, block_on_secret: bool = True) -> None:
        self._block = block_on_secret
        self._bus = get_bus()

    async def before_llm(self, messages: list[dict], context: RunContext) -> list[dict]:
        for msg in messages:
            content = msg.get("content", "")
            if isinstance(content, str):
                await self._scan(content, f"input:{msg.get('role','?')}", context)
        return messages

    async def before_tool(self, tool_name: str, args: dict, context: RunContext) -> dict:
        for key, val in args.items():
            await self._scan(str(val), f"tool_arg:{tool_name}.{key}", context)
        return args

    async def after_llm(self, response: Any, context: RunContext) -> Any:
        from agentwall.safety.output_validator import _extract_text
        text = _extract_text(response)
        await self._scan(text, "llm_output", context)
        return response

    async def _scan(self, text: str, source: str, context: RunContext) -> None:
        matches = scan_for_secrets(text)
        if not matches:
            return

        for match in matches:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.THREAT_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={
                    "threat": "secret_exposed",
                    "secret_type": match.secret_type,
                    "snippet": match.snippet,
                    "source": source,
                },
            ))
            logger.error("SECRET DETECTED | type=%s src=%s run=%s", match.secret_type, source, context.run_id[:8])

        if self._block and any(m.location == "block" for m in matches):
            blocked_types = [m.secret_type for m in matches if m.location == "block"]
            raise InterceptorError(
                f"Secret/credential detected and blocked in '{source}': {', '.join(blocked_types)}",
                severity="critical",
                details={"types": blocked_types, "source": source},
            )
