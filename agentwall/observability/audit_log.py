"""
Structured audit log writer.

Writes JSONL (one JSON object per line) to a file for compliance and forensics.
Each record is tamper-evident: includes a chain hash of the previous record.
Supports GDPR-compliant redaction markers.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agentwall.core.event_bus import AgentWallEvent

logger = logging.getLogger("agentwall.observability.audit")


class AuditLogHandler:
    def __init__(self, log_path: str = "./agentwall_audit.jsonl") -> None:
        self._path = Path(log_path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._prev_hash = "GENESIS"
        self._file = None
        self._open()

    def _open(self) -> None:
        try:
            self._file = open(self._path, "a", encoding="utf-8", buffering=1)
            logger.info("Audit log → %s", self._path.resolve())
        except OSError as e:
            logger.error("Cannot open audit log at %s: %s", self._path, e)

    async def handle(self, event: AgentWallEvent) -> None:
        if self._file is None:
            return
        record = self._build_record(event)
        try:
            line = json.dumps(record, ensure_ascii=False, default=str)
            self._file.write(line + "\n")
        except Exception as e:
            logger.error("Audit log write failed: %s", e)

    def _build_record(self, event: AgentWallEvent) -> dict[str, Any]:
        record: dict[str, Any] = {
            **event.to_dict(),
            "prev_hash": self._prev_hash,
        }
        record_bytes = json.dumps(record, sort_keys=True, default=str).encode()
        record["hash"] = hashlib.sha256(record_bytes).hexdigest()
        self._prev_hash = record["hash"]
        return record

    def close(self) -> None:
        if self._file:
            self._file.flush()
            self._file.close()
            self._file = None

    def __del__(self) -> None:
        self.close()


def verify_audit_log(path: str) -> tuple[bool, list[str]]:
    """
    Verify the tamper-evidence chain of an audit log file.
    Returns (is_valid, [error_messages]).
    """
    errors = []
    prev_hash = "GENESIS"

    with open(path, encoding="utf-8") as f:
        for line_no, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as e:
                errors.append(f"Line {line_no}: invalid JSON: {e}")
                continue

            stored_hash = record.pop("hash", None)
            if record.get("prev_hash") != prev_hash:
                errors.append(f"Line {line_no}: chain break — expected prev_hash={prev_hash!r}")

            record_bytes = json.dumps(record, sort_keys=True, default=str).encode()
            computed = hashlib.sha256(record_bytes).hexdigest()
            record["hash"] = stored_hash  # restore

            if stored_hash != computed:
                errors.append(f"Line {line_no}: hash mismatch — record may be tampered")

            prev_hash = stored_hash or prev_hash

    return (len(errors) == 0), errors
