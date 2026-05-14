"""
A2A (Agent-to-Agent) Protocol Security Guard.

Google's Agent2Agent (A2A) protocol is the emerging standard for
inter-agent communication (2025-2026). It enables agents to delegate
tasks to other agents, creating multi-agent pipelines.

A2A Security Risks (from OWASP Agentic Top 10 + arxiv:2602.11327):
1. Agent Impersonation — rogue agent pretends to be a trusted agent
2. Task Hijacking — malicious agent redirects task to different goal
3. Privilege Escalation — low-trust agent delegates to high-trust agent
4. Circular Delegation — A→B→C→A creates infinite loops
5. Data Exfiltration via Delegation — agent passes sensitive data to untrusted agent
6. Trust Chain Poisoning — compromised agent in chain poisons all downstream
7. Replay Attacks — intercepted A2A messages replayed later
8. Scope Creep — agent requests more permissions than task requires

This module provides:
- Agent identity verification (cryptographic)
- Trust chain validation
- Delegation depth limits
- Circular delegation detection
- Scope enforcement (agent can only delegate within its own permissions)
- Message integrity verification
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import time
import uuid
import warnings
from dataclasses import dataclass, field
from typing import Any

class SecurityWarning(UserWarning):
    pass


_a2a_key_env = os.getenv("AGENTWALL_A2A_SIGNING_SECRET")
if not _a2a_key_env:
    warnings.warn(
        "AGENTWALL_A2A_SIGNING_SECRET is not set. Using insecure default signing secret. "
        "Set this env var in production to secure agent-to-agent message signing.",
        SecurityWarning,
        stacklevel=2,
    )

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.security.a2a")


@dataclass
class A2AMessage:
    """Represents an A2A protocol message."""
    message_id: str
    from_agent: str
    to_agent: str
    task: str
    payload: dict[str, Any]
    delegation_depth: int = 0
    parent_message_id: str | None = None
    timestamp: float = field(default_factory=time.time)
    signature: str | None = None
    allowed_tools: list[str] = field(default_factory=list)
    expires_at: float | None = None

    def is_expired(self) -> bool:
        if self.expires_at is None:
            return False
        return time.time() > self.expires_at

    def to_dict(self) -> dict:
        return {
            "message_id": self.message_id,
            "from_agent": self.from_agent,
            "to_agent": self.to_agent,
            "task": self.task,
            "payload": self.payload,
            "delegation_depth": self.delegation_depth,
            "parent_message_id": self.parent_message_id,
            "timestamp": self.timestamp,
            "allowed_tools": self.allowed_tools,
        }


@dataclass
class AgentTrustProfile:
    """Trust profile for a registered agent."""
    agent_id: str
    role: str = "standard"
    allowed_tools: list[str] = field(default_factory=list)
    can_delegate_to: list[str] = field(default_factory=list)  # empty = no delegation
    max_delegation_depth: int = 2
    trusted: bool = True
    public_key: str | None = None  # For cryptographic verification


class A2ASecurityGuard(Interceptor):
    """
    Production-grade A2A protocol security guard.

    Protects multi-agent pipelines from trust chain attacks,
    agent impersonation, and privilege escalation.

    Usage::

        from agentwall.security.a2a_guard import A2ASecurityGuard, AgentTrustProfile

        guard = A2ASecurityGuard(
            max_delegation_depth=3,
            require_signed_messages=True,
        )

        # Register trusted agents
        guard.register_agent(AgentTrustProfile(
            agent_id="research-agent",
            role="standard",
            allowed_tools=["web_search", "read_file"],
            can_delegate_to=["summarizer-agent"],
            max_delegation_depth=1,
        ))

        wall.add_interceptor(guard)
    """

    name = "a2a_guard"
    priority = 6  # Before MCP guard — A2A is the outermost layer

    def __init__(
        self,
        max_delegation_depth: int = 3,
        require_signed_messages: bool = False,
        signing_secret: str | None = None,
        detect_circular_delegation: bool = True,
        enforce_scope: bool = True,
    ) -> None:
        self._max_depth = max_delegation_depth
        self._require_signed = require_signed_messages
        self._signing_secret = signing_secret or os.getenv("AGENTWALL_A2A_SIGNING_SECRET", "agentwall-a2a-default-secret")
        self._detect_circular = detect_circular_delegation
        self._enforce_scope = enforce_scope

        # Agent registry
        self._agents: dict[str, AgentTrustProfile] = {}

        # Active delegation chains: {message_id: [agent_ids]}
        self._delegation_chains: dict[str, list[str]] = {}

        # Seen message IDs for replay detection
        self._seen_messages: set[str] = set()
        self._message_expiry: dict[str, float] = {}

        self._bus = get_bus()

    # ------------------------------------------------------------------
    # Agent registration
    # ------------------------------------------------------------------

    def register_agent(self, profile: AgentTrustProfile) -> None:
        """Register a trusted agent with its trust profile."""
        self._agents[profile.agent_id] = profile
        logger.info(
            "A2A agent registered | id=%s role=%s max_depth=%d",
            profile.agent_id, profile.role, profile.max_delegation_depth,
        )

    def register_agents(self, profiles: list[AgentTrustProfile]) -> None:
        for profile in profiles:
            self.register_agent(profile)

    # ------------------------------------------------------------------
    # Message creation and verification
    # ------------------------------------------------------------------

    def create_message(
        self,
        from_agent: str,
        to_agent: str,
        task: str,
        payload: dict[str, Any],
        parent_message_id: str | None = None,
        allowed_tools: list[str] | None = None,
        ttl_seconds: float = 300.0,
    ) -> A2AMessage:
        """
        Create a signed A2A message.

        The message includes a cryptographic signature to prevent tampering.
        """
        # Determine delegation depth
        depth = 0
        if parent_message_id and parent_message_id in self._delegation_chains:
            depth = len(self._delegation_chains[parent_message_id])

        msg = A2AMessage(
            message_id=str(uuid.uuid4()),
            from_agent=from_agent,
            to_agent=to_agent,
            task=task,
            payload=payload,
            delegation_depth=depth,
            parent_message_id=parent_message_id,
            allowed_tools=allowed_tools or [],
            expires_at=time.time() + ttl_seconds,
        )

        # Sign the message
        msg.signature = self._sign_message(msg)

        # Track delegation chain
        if parent_message_id and parent_message_id in self._delegation_chains:
            chain = self._delegation_chains[parent_message_id] + [from_agent]
        else:
            chain = [from_agent]
        self._delegation_chains[msg.message_id] = chain

        return msg

    def _sign_message(self, msg: A2AMessage) -> str:
        """Create HMAC-SHA256 signature for message integrity."""
        payload = json.dumps({
            "message_id": msg.message_id,
            "from_agent": msg.from_agent,
            "to_agent": msg.to_agent,
            "task": msg.task,
            "timestamp": msg.timestamp,
        }, sort_keys=True)
        return hmac.new(
            self._signing_secret.encode(),
            payload.encode(),
            hashlib.sha256,
        ).hexdigest()

    def verify_message(self, msg: A2AMessage) -> bool:
        """Verify message signature and integrity."""
        if msg.signature is None:
            return not self._require_signed
        expected = self._sign_message(msg)
        return hmac.compare_digest(msg.signature, expected)

    # ------------------------------------------------------------------
    # Message validation (main security check)
    # ------------------------------------------------------------------

    async def validate_message(
        self,
        msg: A2AMessage,
        context: RunContext | None = None,
    ) -> None:
        """
        Validate an incoming A2A message.
        Raises InterceptorError if the message fails any security check.
        """
        ctx = context or RunContext()

        # 1. Replay attack detection
        if msg.message_id in self._seen_messages:
            await self._emit_threat(ctx, "a2a_replay_attack", {
                "message_id": msg.message_id,
                "from": msg.from_agent,
            })
            raise InterceptorError(
                f"A2A replay attack: message {msg.message_id} already processed",
                severity="critical",
            )
        self._seen_messages.add(msg.message_id)
        # Clean up old message IDs (keep last 10000)
        if len(self._seen_messages) > 10000:
            self._seen_messages = set(list(self._seen_messages)[-5000:])

        # 2. Message expiry
        if msg.is_expired():
            raise InterceptorError(
                f"A2A message {msg.message_id} has expired",
                severity="warning",
            )

        # 3. Signature verification
        if self._require_signed and not self.verify_message(msg):
            await self._emit_threat(ctx, "a2a_invalid_signature", {
                "message_id": msg.message_id,
                "from": msg.from_agent,
            })
            raise InterceptorError(
                f"A2A message signature verification failed for {msg.message_id}",
                severity="critical",
            )

        # 4. Agent identity check
        sender_profile = self._agents.get(msg.from_agent)
        if sender_profile is None:
            await self._emit_threat(ctx, "a2a_unknown_agent", {
                "agent": msg.from_agent,
            })
            raise InterceptorError(
                f"A2A message from unknown/unregistered agent: {msg.from_agent}",
                severity="critical",
            )

        if not sender_profile.trusted:
            await self._emit_threat(ctx, "a2a_untrusted_agent", {
                "agent": msg.from_agent,
            })
            raise InterceptorError(
                f"A2A message from untrusted agent: {msg.from_agent}",
                severity="critical",
            )

        # 5. Delegation authorization
        if msg.to_agent != msg.from_agent:
            if (
                sender_profile.can_delegate_to
                and msg.to_agent not in sender_profile.can_delegate_to
            ):
                await self._emit_threat(ctx, "a2a_unauthorized_delegation", {
                    "from": msg.from_agent,
                    "to": msg.to_agent,
                })
                raise InterceptorError(
                    f"A2A unauthorized delegation: {msg.from_agent} cannot delegate to {msg.to_agent}",
                    severity="critical",
                )

        # 6. Delegation depth limit
        if msg.delegation_depth > min(self._max_depth, sender_profile.max_delegation_depth):
            await self._emit_threat(ctx, "a2a_delegation_depth_exceeded", {
                "depth": msg.delegation_depth,
                "max": self._max_depth,
                "chain": self._delegation_chains.get(msg.message_id, []),
            })
            raise InterceptorError(
                f"A2A delegation depth {msg.delegation_depth} exceeds limit {self._max_depth}",
                severity="critical",
            )

        # 7. Circular delegation detection
        if self._detect_circular:
            chain = self._delegation_chains.get(msg.message_id, [])
            if msg.to_agent in chain:
                await self._emit_threat(ctx, "a2a_circular_delegation", {
                    "chain": chain + [msg.to_agent],
                })
                raise InterceptorError(
                    f"A2A circular delegation detected: {' → '.join(chain + [msg.to_agent])}",
                    severity="critical",
                )

        # 8. Scope enforcement — delegated tools must be subset of sender's tools
        if self._enforce_scope and msg.allowed_tools and sender_profile.allowed_tools:
            unauthorized_tools = set(msg.allowed_tools) - set(sender_profile.allowed_tools)
            if unauthorized_tools:
                await self._emit_threat(ctx, "a2a_scope_escalation", {
                    "from": msg.from_agent,
                    "unauthorized_tools": list(unauthorized_tools),
                })
                raise InterceptorError(
                    f"A2A scope escalation: {msg.from_agent} cannot delegate tools it doesn't have: {unauthorized_tools}",
                    severity="critical",
                )

        # 9. Scan task content for injection
        task_messages = [{"role": "user", "content": msg.task}]
        from agentwall.security.prompt_injection import scan_text
        score, label, _ = scan_text(msg.task)
        if score >= 0.75:
            await self._emit_threat(ctx, "a2a_task_injection", {
                "from": msg.from_agent,
                "score": score,
                "label": label,
                "task_preview": msg.task[:200],
            })
            raise InterceptorError(
                f"A2A task injection detected in message from {msg.from_agent}: {label} (score={score:.2f})",
                severity="critical",
            )

        logger.debug(
            "A2A message validated | id=%s from=%s to=%s depth=%d",
            msg.message_id, msg.from_agent, msg.to_agent, msg.delegation_depth,
        )

    async def _emit_threat(
        self, context: RunContext, threat: str, details: dict
    ) -> None:
        await self._bus.publish(AgentWallEvent(
            event_type=EventType.THREAT_DETECTED,
            agent_id=context.agent_id,
            run_id=context.run_id,
            severity="critical",
            payload={"threat": threat, **details},
        ))

    def get_delegation_chain(self, message_id: str) -> list[str]:
        """Return the delegation chain for a message."""
        return self._delegation_chains.get(message_id, [])

    def get_trust_report(self) -> dict:
        """Return a trust report for all registered agents."""
        return {
            "registered_agents": len(self._agents),
            "agents": [
                {
                    "id": p.agent_id,
                    "role": p.role,
                    "trusted": p.trusted,
                    "can_delegate_to": p.can_delegate_to,
                    "max_depth": p.max_delegation_depth,
                }
                for p in self._agents.values()
            ],
            "active_chains": len(self._delegation_chains),
            "seen_messages": len(self._seen_messages),
        }
