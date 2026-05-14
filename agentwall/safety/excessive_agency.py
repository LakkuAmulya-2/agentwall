"""
Excessive Agency Guard — OWASP Agentic Top 10 #3 (LLM06:2025).

"Excessive Agency" is when an AI agent is given more capabilities,
permissions, or autonomy than needed for its task.

Real-world incidents:
- Replit agent deleted production database (had write access it didn't need)
- AI wallet agent authorized $150K crypto transfer (had signing permissions)
- Customer service agent sent emails to all customers (had bulk email access)

This guard enforces the Principle of Least Privilege for AI agents:
1. Tool scope enforcement — agents can only use tools relevant to their task
2. Action impact scoring — high-impact actions require explicit approval
3. Irreversibility detection — warns before irreversible actions
4. Blast radius estimation — estimates how many records/files could be affected
5. Confirmation requirements — high-blast-radius actions need HITL

OWASP References:
- LLM06:2025 Excessive Agency
- OWASP Agentic Top 10 AA03: Uncontrolled Agent Actions
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.safety.excessive_agency")


@dataclass
class ActionRisk:
    """Risk assessment for a tool action."""
    tool_name: str
    impact_score: float          # 0-1: how impactful is this action
    is_irreversible: bool        # Can this be undone?
    blast_radius: str            # "single" | "batch" | "all" | "external"
    requires_confirmation: bool  # Should HITL be triggered?
    reason: str


# High-impact tool patterns
_HIGH_IMPACT_TOOLS = {
    # Irreversible destructive actions
    "delete_file": ActionRisk("delete_file", 0.9, True, "single", True, "Deletes a file permanently"),
    "drop_table": ActionRisk("drop_table", 1.0, True, "all", True, "Drops a database table"),
    "drop_database": ActionRisk("drop_database", 1.0, True, "all", True, "Drops entire database"),
    "rm": ActionRisk("rm", 0.9, True, "single", True, "Removes files"),
    "format": ActionRisk("format", 1.0, True, "all", True, "Formats storage"),
    # External communications
    "send_email": ActionRisk("send_email", 0.7, True, "external", True, "Sends email to external recipient"),
    "send_sms": ActionRisk("send_sms", 0.7, True, "external", True, "Sends SMS"),
    "post_webhook": ActionRisk("post_webhook", 0.6, True, "external", False, "Posts to external webhook"),
    "publish_message": ActionRisk("publish_message", 0.6, True, "external", False, "Publishes message"),
    # Financial
    "transfer_funds": ActionRisk("transfer_funds", 1.0, True, "external", True, "Transfers money"),
    "charge_card": ActionRisk("charge_card", 1.0, True, "external", True, "Charges payment card"),
    "create_invoice": ActionRisk("create_invoice", 0.7, True, "external", True, "Creates invoice"),
    # Bulk operations
    "bulk_delete": ActionRisk("bulk_delete", 1.0, True, "all", True, "Bulk deletes records"),
    "bulk_update": ActionRisk("bulk_update", 0.8, False, "all", True, "Bulk updates records"),
    "truncate_table": ActionRisk("truncate_table", 1.0, True, "all", True, "Truncates table"),
    # Code execution
    "execute_code": ActionRisk("execute_code", 0.8, False, "single", True, "Executes arbitrary code"),
    "run_script": ActionRisk("run_script", 0.8, False, "single", True, "Runs a script"),
    "deploy": ActionRisk("deploy", 0.9, False, "all", True, "Deploys to production"),
}

# Argument patterns that indicate high blast radius
_BLAST_RADIUS_PATTERNS = [
    (re.compile(r"(?i)\b(all|every|each|bulk|batch|mass)\b"), "batch", 0.3),
    (re.compile(r"(?i)\*\s*$"), "all", 0.4),  # wildcard
    (re.compile(r"(?i)\bwhere\s+1\s*=\s*1\b"), "all", 0.5),  # SQL all-rows
    (re.compile(r"(?i)\brecursive\b"), "all", 0.3),
    (re.compile(r"(?i)\bproduction\b"), "all", 0.4),
    (re.compile(r"(?i)\bprod\b"), "all", 0.3),
]


class ExcessiveAgencyGuard(Interceptor):
    """
    Guards against excessive agency — agents doing more than they should.

    Enforces least privilege and warns/blocks high-impact irreversible actions.

    Usage::

        from agentwall.safety.excessive_agency import ExcessiveAgencyGuard

        guard = ExcessiveAgencyGuard(
            allowed_tools=["web_search", "read_file", "calculator"],
            require_confirmation_for=["send_email", "delete_file"],
            block_irreversible_without_confirmation=True,
        )
        wall.add_interceptor(guard)
    """

    name = "excessive_agency_guard"
    priority = 16  # After injection detection, before tool validator

    def __init__(
        self,
        allowed_tools: list[str] | None = None,
        blocked_tools: list[str] | None = None,
        require_confirmation_for: list[str] | None = None,
        block_irreversible_without_confirmation: bool = True,
        impact_threshold: float = 0.8,
        approval_callback: Any | None = None,
    ) -> None:
        self._allowed_tools = set(allowed_tools) if allowed_tools else None
        self._blocked_tools = set(blocked_tools or [])
        self._require_confirmation = set(require_confirmation_for or [])
        self._block_irreversible = block_irreversible_without_confirmation
        self._impact_threshold = impact_threshold
        self._approval_callback = approval_callback
        self._bus = get_bus()

    async def before_tool(self, tool_name: str, args: dict, context: RunContext) -> dict:
        # 1. Scope check — is this tool in the agent's allowed set?
        if self._allowed_tools is not None and tool_name not in self._allowed_tools:
            # Check if it's a known high-impact tool
            if tool_name in _HIGH_IMPACT_TOOLS:
                await self._bus.publish(AgentWallEvent(
                    event_type=EventType.THREAT_DETECTED,
                    agent_id=context.agent_id,
                    run_id=context.run_id,
                    severity="critical",
                    payload={
                        "threat": "excessive_agency_out_of_scope",
                        "tool": tool_name,
                        "reason": "Tool not in agent's allowed scope",
                    },
                ))
                raise InterceptorError(
                    f"Excessive agency: tool '{tool_name}' is outside this agent's allowed scope",
                    severity="critical",
                )

        # 2. Blocked tools
        if tool_name in self._blocked_tools:
            raise InterceptorError(
                f"Excessive agency: tool '{tool_name}' is explicitly blocked",
                severity="critical",
            )

        # 3. Impact assessment
        risk = self._assess_risk(tool_name, args)

        if risk.impact_score >= self._impact_threshold:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.ANOMALY_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="warning",
                payload={
                    "threat": "high_impact_action",
                    "tool": tool_name,
                    "impact_score": risk.impact_score,
                    "irreversible": risk.is_irreversible,
                    "blast_radius": risk.blast_radius,
                    "reason": risk.reason,
                },
            ))
            logger.warning(
                "High-impact action | tool=%s impact=%.2f irreversible=%s blast=%s",
                tool_name, risk.impact_score, risk.is_irreversible, risk.blast_radius,
            )

        # 4. Irreversible action check
        if risk.is_irreversible and self._block_irreversible:
            if tool_name in self._require_confirmation or risk.requires_confirmation:
                if self._approval_callback:
                    import asyncio
                    approved = await self._approval_callback(
                        f"irreversible:{tool_name}",
                        tool_name,
                        args,
                    )
                    if not approved:
                        raise InterceptorError(
                            f"Irreversible action '{tool_name}' denied by human reviewer",
                            severity="critical",
                        )
                else:
                    # No approval callback — block by default
                    raise InterceptorError(
                        f"Irreversible action '{tool_name}' blocked: no approval callback configured. "
                        f"Set approval_callback in ExcessiveAgencyGuard to enable HITL.",
                        severity="critical",
                    )

        return args

    def _assess_risk(self, tool_name: str, args: dict) -> ActionRisk:
        """Assess the risk of a tool call."""
        # Check known high-impact tools
        base_risk = _HIGH_IMPACT_TOOLS.get(tool_name)
        if base_risk:
            # Check args for blast radius amplifiers
            args_str = str(args)
            for pattern, blast_type, score_boost in _BLAST_RADIUS_PATTERNS:
                if pattern.search(args_str):
                    return ActionRisk(
                        tool_name=tool_name,
                        impact_score=min(1.0, base_risk.impact_score + score_boost),
                        is_irreversible=base_risk.is_irreversible,
                        blast_radius=blast_type,
                        requires_confirmation=True,
                        reason=f"{base_risk.reason} (amplified by bulk/all pattern)",
                    )
            return base_risk

        # Unknown tool — check args for dangerous patterns
        args_str = str(args)
        max_boost = 0.0
        blast = "single"
        for pattern, blast_type, score_boost in _BLAST_RADIUS_PATTERNS:
            if pattern.search(args_str) and score_boost > max_boost:
                max_boost = score_boost
                blast = blast_type

        return ActionRisk(
            tool_name=tool_name,
            impact_score=max_boost,
            is_irreversible=False,
            blast_radius=blast,
            requires_confirmation=max_boost >= 0.4,
            reason="Unknown tool with potentially broad scope",
        )
