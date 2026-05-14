"""
Audit log querying and filtering — production-grade forensics support.

Enables searching, filtering, and exporting of audit logs for compliance.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger("agentwall.observability.audit_query")


@dataclass
class AuditQuery:
    """Query parameters for audit log search."""
    agent_id: str | None = None
    run_id: str | None = None
    event_type: str | None = None
    severity: str | None = None
    threat_type: str | None = None
    start_time: datetime | None = None
    end_time: datetime | None = None
    limit: int = 100
    offset: int = 0

    def matches(self, record: dict[str, Any]) -> bool:
        """Check if a record matches this query."""
        if self.agent_id and record.get("agent_id") != self.agent_id:
            return False
        if self.run_id and record.get("run_id") != self.run_id:
            return False
        if self.event_type and record.get("event_type") != self.event_type:
            return False
        if self.severity and record.get("severity") != self.severity:
            return False
        if self.threat_type:
            payload_threat = record.get("payload", {}).get("threat")
            if payload_threat != self.threat_type:
                return False
        if self.start_time:
            ts_str = record.get("timestamp", "")
            if ts_str:
                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                if ts < self.start_time:
                    return False
        if self.end_time:
            ts_str = record.get("timestamp", "")
            if ts_str:
                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                if ts > self.end_time:
                    return False
        return True


class AuditLogQueryEngine:
    """Search and analyze audit logs."""

    def __init__(self, log_path: str) -> None:
        self._path = Path(log_path)

    def query(self, q: AuditQuery) -> tuple[list[dict[str, Any]], int]:
        """
        Execute a query against the audit log.
        Returns (records, total_matches) — respects limit/offset.
        """
        all_matches = []

        if not self._path.exists():
            return [], 0

        try:
            with open(self._path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                        if q.matches(record):
                            all_matches.append(record)
                    except json.JSONDecodeError:
                        logger.warning("Skipped malformed line in audit log")

        except OSError as e:
            logger.error("Failed to query audit log: %s", e)
            return [], 0

        total = len(all_matches)
        page = all_matches[q.offset : q.offset + q.limit]
        return page, total

    def get_summary(self, start_time: datetime | None = None, end_time: datetime | None = None) -> dict[str, Any]:
        """Get a summary of audit log contents."""
        q = AuditQuery(start_time=start_time, end_time=end_time, limit=999999)
        records, _ = self.query(q)

        summary = {
            "total_records": len(records),
            "event_types": {},
            "severity_breakdown": {},
            "agents": set(),
            "threats": {},
        }

        for record in records:
            et = record.get("event_type", "unknown")
            summary["event_types"][et] = summary["event_types"].get(et, 0) + 1

            sev = record.get("severity", "info")
            summary["severity_breakdown"][sev] = summary["severity_breakdown"].get(sev, 0) + 1

            agent = record.get("agent_id")
            if agent:
                summary["agents"].add(agent)

            threat = record.get("payload", {}).get("threat")
            if threat:
                summary["threats"][threat] = summary["threats"].get(threat, 0) + 1

        summary["agents"] = list(summary["agents"])
        return summary

    def export_csv(self, q: AuditQuery, output_path: str) -> None:
        """Export query results to CSV."""
        import csv

        records, _ = self.query(q)
        with open(output_path, "w", newline="", encoding="utf-8") as f:
            if not records:
                return

            fieldnames = [
                "timestamp", "event_type", "severity", "agent_id", "run_id",
                "threat", "details",
            ]
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()

            for record in records:
                payload = record.get("payload", {})
                writer.writerow({
                    "timestamp": record.get("timestamp", ""),
                    "event_type": record.get("event_type", ""),
                    "severity": record.get("severity", ""),
                    "agent_id": record.get("agent_id", ""),
                    "run_id": record.get("run_id", ""),
                    "threat": payload.get("threat", ""),
                    "details": json.dumps(payload, default=str)[:500],
                })

        logger.info("Exported %d audit records to %s", len(records), output_path)
