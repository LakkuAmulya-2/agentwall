"""
Multi-Agent Trust Chain.

When agent A calls agent B, B must verify A's identity and trust level
before executing the delegated task. Prevents rogue agents from
impersonating trusted agents in a pipeline.

Trust levels: UNTRUSTED → VERIFIED → TRUSTED → PRIVILEGED
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.security.agent_identity import AgentToken, verify_token

logger = logging.getLogger("agentwall.governance.trust_chain")


class TrustLevel(IntEnum):
    UNTRUSTED = 0
    VERIFIED = 1     # identity confirmed, standard permissions
    TRUSTED = 2      # identity confirmed + known good track record
    PRIVILEGED = 3   # identity + explicit elevated grant


@dataclass
class TrustEntry:
    agent_id: str
    trust_level: TrustLevel = TrustLevel.UNTRUSTED
    granted_by: str | None = None
    reason: str = ""


class TrustChain:
    """
    Registry of inter-agent trust relationships.

    Usage::

        trust = TrustChain()
        trust.grant("orchestrator", TrustLevel.PRIVILEGED)
        trust.grant("researcher", TrustLevel.TRUSTED)

        # When sub-agent receives a message from "orchestrator":
        level = trust.check("orchestrator", caller_token)
        if level >= TrustLevel.TRUSTED:
            proceed()
    """

    def __init__(self) -> None:
        self._registry: dict[str, TrustEntry] = {}
        self._bus = get_bus()

    def grant(
        self,
        agent_id: str,
        level: TrustLevel,
        granted_by: str = "system",
        reason: str = "",
    ) -> None:
        self._registry[agent_id] = TrustEntry(
            agent_id=agent_id,
            trust_level=level,
            granted_by=granted_by,
            reason=reason,
        )
        logger.info("Trust granted | agent=%s level=%s by=%s", agent_id, level.name, granted_by)

    def revoke(self, agent_id: str) -> None:
        self._registry.pop(agent_id, None)
        logger.warning("Trust revoked | agent=%s", agent_id)

    def check(
        self,
        agent_id: str,
        token: AgentToken | None = None,
        context: RunContext | None = None,
    ) -> TrustLevel:
        """
        Check trust level for an agent.
        If a token is provided, it must be valid for VERIFIED+ levels.
        """
        entry = self._registry.get(agent_id)
        if entry is None:
            if context:
                import asyncio
                asyncio.get_event_loop().run_until_complete(
                    self._bus.publish(AgentWallEvent(
                        event_type=EventType.ACCESS_DENIED,
                        agent_id=context.agent_id,
                        run_id=context.run_id,
                        severity="warning",
                        payload={"reason": "unknown_agent", "caller": agent_id},
                    ))
                )
            return TrustLevel.UNTRUSTED

        # If token provided, verify it
        if token is not None and entry.trust_level >= TrustLevel.VERIFIED:
            verified = verify_token(token)
            if verified is None or verified.agent_id != agent_id:
                logger.error("Token verification failed for agent=%s — downgrading to UNTRUSTED", agent_id)
                return TrustLevel.UNTRUSTED

        return entry.trust_level

    def require_trust(
        self,
        agent_id: str,
        min_level: TrustLevel,
        token: AgentToken | None = None,
        context: RunContext | None = None,
    ) -> None:
        """Raise if agent does not meet minimum trust level."""
        actual = self.check(agent_id, token, context)
        if actual < min_level:
            msg = (
                f"Agent '{agent_id}' has trust level {actual.name}, "
                f"but {min_level.name} is required."
            )
            logger.error(msg)
            raise PermissionError(msg)

    def summary(self) -> list[dict]:
        return [
            {
                "agent_id": e.agent_id,
                "trust_level": e.trust_level.name,
                "granted_by": e.granted_by,
                "reason": e.reason,
            }
            for e in self._registry.values()
        ]
