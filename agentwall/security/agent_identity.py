"""
Agent Identity & Trust Tokens.

Solves: 45.6% of teams use shared API keys (no per-agent identity).

Each agent gets a cryptographically signed identity token.
Multi-agent workflows can verify caller identity before trusting messages.
Prevents rogue-agent impersonation (OWASP ASI — Rogue Agents).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import time
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger("agentwall.security.identity")

_DEFAULT_SECRET = os.getenv("AGENTWALL_SIGNING_SECRET", "change-me-in-production-use-env-var")


@dataclass
class AgentToken:
    agent_id: str
    role: str
    issued_at: float
    expires_at: float
    run_id: str
    permissions: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    signature: str = ""

    def is_expired(self) -> bool:
        return time.time() > self.expires_at

    def to_dict(self) -> dict:
        return {
            "agent_id": self.agent_id,
            "role": self.role,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "run_id": self.run_id,
            "permissions": self.permissions,
            "metadata": self.metadata,
        }

    def to_compact(self) -> str:
        """Compact token for passing between agents."""
        payload = json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True)
        import base64
        return base64.urlsafe_b64encode(payload.encode()).decode() + "." + self.signature[:16]


class AgentIdentityIssuer:
    """
    Issues and verifies per-agent identity tokens.

    Usage::

        issuer = AgentIdentityIssuer(secret="your-secret")

        # Issue token for a new agent run
        token = issuer.issue(agent_id="researcher-1", role="standard", run_id="abc123")

        # Pass to another agent; verify on receipt
        verified = issuer.verify(token)
        if verified:
            print(f"Trusted message from {verified.agent_id}")
    """

    def __init__(self, secret: str = _DEFAULT_SECRET, ttl_seconds: int = 3600) -> None:
        self._secret = secret.encode()
        self._ttl = ttl_seconds

    def issue(
        self,
        agent_id: str,
        role: str = "standard",
        run_id: str = "",
        permissions: list[str] | None = None,
        metadata: dict | None = None,
    ) -> AgentToken:
        now = time.time()
        token = AgentToken(
            agent_id=agent_id,
            role=role,
            issued_at=now,
            expires_at=now + self._ttl,
            run_id=run_id,
            permissions=permissions or [],
            metadata=metadata or {},
        )
        token.signature = self._sign(token)
        return token

    def verify(self, token: AgentToken) -> AgentToken | None:
        """Return token if valid, None if forged or expired."""
        if token.is_expired():
            logger.warning("Agent token expired | agent=%s", token.agent_id)
            return None
        expected = self._sign(token)
        if not hmac.compare_digest(expected, token.signature):
            logger.error("Agent token signature mismatch | agent=%s — possible impersonation!", token.agent_id)
            return None
        return token

    def _sign(self, token: AgentToken) -> str:
        payload = json.dumps(token.to_dict(), separators=(",", ":"), sort_keys=True)
        return hmac.new(self._secret, payload.encode(), hashlib.sha256).hexdigest()


# Module-level default issuer
_default_issuer: AgentIdentityIssuer | None = None


def get_issuer() -> AgentIdentityIssuer:
    global _default_issuer
    if _default_issuer is None:
        _default_issuer = AgentIdentityIssuer()
    return _default_issuer


def issue_token(agent_id: str, role: str = "standard", run_id: str = "") -> AgentToken:
    return get_issuer().issue(agent_id=agent_id, role=role, run_id=run_id)


def verify_token(token: AgentToken) -> AgentToken | None:
    return get_issuer().verify(token)
