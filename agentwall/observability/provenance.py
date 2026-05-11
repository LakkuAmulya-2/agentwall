"""
Data Provenance Tracker.

Research: In multi-agent pipelines, data provenance is frequently lost during
agent-to-agent communication — leading to classified data being exposed to
unauthorized users without any metadata about its sensitivity.
(Equinix / Microsoft Taxonomy of Failure Modes 2026)

This tracker:
1. Tags every data item with its source, transformations, and sensitivity
2. Propagates provenance metadata through agent calls
3. Detects when sensitive data crosses trust boundaries without authorization
4. Generates data lineage reports for compliance audits

GDPR Article 30 requires records of processing activities including data origin.
"""
from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus

logger = logging.getLogger("agentwall.observability.provenance")


@dataclass
class DataRecord:
    """Tracks a piece of data through the agent pipeline."""
    data_id: str
    content_hash: str
    source: str                       # e.g. "user_input", "tool:web_search", "memory:key1"
    sensitivity: str = "public"       # public | internal | confidential | restricted
    created_at: str = ""
    transformations: list[str] = field(default_factory=list)
    accessed_by: list[str] = field(default_factory=list)    # agent_ids
    lineage: list[dict] = field(default_factory=list)       # provenance chain

    def __post_init__(self) -> None:
        if not self.created_at:
            self.created_at = datetime.now(timezone.utc).isoformat()

    def record_access(self, agent_id: str, purpose: str = "") -> None:
        self.accessed_by.append(agent_id)
        self.lineage.append({
            "agent": agent_id, "action": "access",
            "purpose": purpose, "ts": datetime.now(timezone.utc).isoformat(),
        })

    def record_transform(self, agent_id: str, transformation: str) -> None:
        self.transformations.append(transformation)
        self.lineage.append({
            "agent": agent_id, "action": "transform",
            "transformation": transformation, "ts": datetime.now(timezone.utc).isoformat(),
        })

    def to_dict(self) -> dict:
        return {
            "data_id": self.data_id,
            "source": self.source,
            "sensitivity": self.sensitivity,
            "created_at": self.created_at,
            "transformations": self.transformations,
            "accessed_by": self.accessed_by,
            "lineage": self.lineage,
        }


class ProvenanceTracker:
    """
    Tracks data items and their journey through the agent pipeline.

    Usage::
        tracker = ProvenanceTracker()

        # Tag incoming data
        record = tracker.track(
            data="User medical record content...",
            source="ehr_database",
            sensitivity="confidential",
        )

        # When agent uses this data
        tracker.record_access(record.data_id, agent_id="researcher", purpose="summarize")

        # Check if data can cross a trust boundary
        if not tracker.can_cross_boundary(record.data_id, from_role="admin", to_role="standard"):
            raise PermissionError("Data sensitivity too high for this role")

        # Get lineage report
        report = tracker.lineage_report(record.data_id)
    """

    def __init__(self) -> None:
        self._records: dict[str, DataRecord] = {}
        self._bus = get_bus()
        self._id_counter = 0

    def track(
        self,
        data: str | Any,
        source: str,
        sensitivity: str = "public",
        agent_id: str | None = None,
    ) -> DataRecord:
        self._id_counter += 1
        content = str(data)
        data_id = f"data-{self._id_counter:04d}"
        content_hash = hashlib.sha256(content.encode()).hexdigest()[:16]

        record = DataRecord(
            data_id=data_id,
            content_hash=content_hash,
            source=source,
            sensitivity=sensitivity,
        )
        if agent_id:
            record.record_access(agent_id, purpose="initial_tracking")

        self._records[data_id] = record
        logger.debug("Data tracked | id=%s source=%s sensitivity=%s", data_id, source, sensitivity)
        return record

    def record_access(self, data_id: str, agent_id: str, purpose: str = "") -> None:
        if data_id in self._records:
            self._records[data_id].record_access(agent_id, purpose)

    def record_transform(self, data_id: str, agent_id: str, transformation: str) -> None:
        if data_id in self._records:
            self._records[data_id].record_transform(agent_id, transformation)

    # Sensitivity → minimum role required to access
    _SENSITIVITY_LEVELS = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
    _ROLE_CLEARANCE = {"admin": 3, "standard": 1, "restricted": 0, "readonly": 0}

    def can_cross_boundary(
        self,
        data_id: str,
        from_role: str,
        to_role: str,
    ) -> bool:
        record = self._records.get(data_id)
        if not record:
            return True
        data_level = self._SENSITIVITY_LEVELS.get(record.sensitivity, 0)
        to_clearance = self._ROLE_CLEARANCE.get(to_role, 0)
        return to_clearance >= data_level

    async def check_boundary_crossing(
        self,
        data_id: str,
        from_agent: str,
        to_agent: str,
        from_role: str,
        to_role: str,
        context: RunContext,
    ) -> bool:
        allowed = self.can_cross_boundary(data_id, from_role, to_role)
        if not allowed:
            record = self._records.get(data_id)
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.COMPLIANCE_FLAG,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={
                    "threat": "data_boundary_violation",
                    "data_id": data_id,
                    "sensitivity": record.sensitivity if record else "unknown",
                    "from": f"{from_agent}({from_role})",
                    "to": f"{to_agent}({to_role})",
                },
            ))
            logger.error(
                "Data boundary violation | data=%s sensitivity=%s %s→%s",
                data_id, record.sensitivity if record else "?", from_role, to_role,
            )
        return allowed

    def lineage_report(self, data_id: str) -> dict | None:
        record = self._records.get(data_id)
        return record.to_dict() if record else None

    def full_report(self) -> list[dict]:
        return [r.to_dict() for r in self._records.values()]
