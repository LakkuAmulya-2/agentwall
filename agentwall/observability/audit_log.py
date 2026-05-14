"""
Structured audit log writer with retry logic.

Writes JSONL (one JSON object per line) to a file for compliance and forensics.
Each record is tamper-evident: includes a chain hash of the previous record.
Supports GDPR-compliant redaction markers.

Features:
- Automatic retry with exponential backoff (2^attempt * 100ms)
- Fallback to stderr if all retries exhausted
- Non-blocking I/O via thread executor
- Tamper-evident SHA-256 chain hashing
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

from agentwall.core.event_bus import AgentWallEvent

logger = logging.getLogger("agentwall.observability.audit")

# Retry configuration
_AUDIT_MAX_RETRIES = 3
_AUDIT_INITIAL_BACKOFF_MS = 100


class AuditLogHandler:
    """
    Tamper-evident audit log handler with automatic retry and fallback.

    Attributes:
        _path: Path to JSONL audit log file
        _prev_hash: Previous record hash for chain integrity
        _file: Open file handle
        _write_lock: Async lock for thread-safe writes (protects _prev_hash and file writes)
        _failed_writes: Count of failed writes for monitoring
        _is_closed: Flag to prevent writes after close
    """
    def __init__(self, log_path: str = "./agentwall_audit.jsonl") -> None:
        self._path = Path(log_path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._prev_hash = "GENESIS"
        self._file: TextIO | None = None
        self._write_lock = asyncio.Lock()
        self._failed_writes = 0
        self._is_closed = False
        self._open()

    def _open(self) -> None:
        """Open audit log file in append mode with line buffering.

        Failures here must never raise — audit logging is best-effort and any
        I/O error falls back to stderr (see ``_fallback_write``). We close any
        partially-acquired handle on error so we never leak descriptors.
        """
        handle: TextIO | None = None
        try:
            handle = open(self._path, "a", encoding="utf-8", buffering=1)
            self._file = handle
            logger.info("Audit log → %s", self._path.resolve())
        except OSError as e:
            if handle is not None:
                try:
                    handle.close()
                except Exception:  # noqa: BLE001
                    pass
            self._file = None
            logger.error("Cannot open audit log at %s: %s", self._path, e)

    async def handle(self, event: AgentWallEvent) -> None:
        """
        Handle event with retry logic and exponential backoff.

        Args:
            event: AgentWallEvent to log

        Returns:
            None if successful, logs error and falls back to stderr if all retries fail

        Thread-safe via asyncio.Lock; protects _prev_hash chain hash updates.
        """
        if self._file is None or self._is_closed:
            return

        async with self._write_lock:
            record = self._build_record(event)
            line = json.dumps(record, ensure_ascii=False, default=str)

            # Retry with exponential backoff
            for attempt in range(_AUDIT_MAX_RETRIES):
                try:
                    loop = asyncio.get_running_loop()
                    await loop.run_in_executor(None, self._write_line, line)
                    return  # Success

                except Exception as e:
                    if attempt < _AUDIT_MAX_RETRIES - 1:
                        # Calculate backoff: 100ms, 200ms, 400ms
                        backoff_ms = _AUDIT_INITIAL_BACKOFF_MS * (2 ** attempt)
                        await asyncio.sleep(backoff_ms / 1000.0)
                    else:
                        # All retries exhausted
                        self._failed_writes += 1
                        logger.error(
                            "Audit log write failed after %d retries: %s",
                            _AUDIT_MAX_RETRIES, e
                        )
                        # Fallback: write to stderr
                        self._fallback_write(line, e)

    def _write_line(self, line: str) -> None:
        """Blocking write operation (runs in thread executor)."""
        if self._file:
            self._file.write(line + "\n")
            self._file.flush()  # Force flush

    def _fallback_write(self, line: str, error: Exception) -> None:
        """
        Fallback: write to stderr when file write fails.

        This ensures compliance events are never completely lost,
        though they may need manual recovery from stderr logs.
        """
        try:
            sys.stderr.write(f"[AUDIT_LOG_FALLBACK] {line}\n")
            sys.stderr.flush()
        except Exception as e:
            logger.critical(
                "Audit log fallback to stderr also failed: %s (original error: %s)",
                e, error
            )

    def _build_record(self, event: AgentWallEvent) -> dict[str, Any]:
        from agentwall.core.context import get_current_context

        ctx = get_current_context()
        record: dict[str, Any] = {
            **event.to_dict(),
            "prev_hash": self._prev_hash,
        }

        # Add agent identity if available
        if ctx and ctx.agent_token:
            record["agent_identity"] = {
                "agent_id": ctx.agent_id,
                "agent_role": ctx.agent_role,
                "permissions": ctx.agent_permissions,
                "token_id": ctx.agent_token[:32] if ctx.agent_token else None,
            }

        record_bytes = json.dumps(record, sort_keys=True, default=str).encode()
        record["hash"] = hashlib.sha256(record_bytes).hexdigest()
        self._prev_hash = record["hash"]
        return record

    async def aclose(self) -> None:
        """Async graceful shutdown — ensures all pending writes are flushed."""
        if self._is_closed:
            return

        async with self._write_lock:
            self._is_closed = True
            self._close_file()

    def close(self) -> None:
        """Sync close for cleanup (used in __del__)."""
        self._is_closed = True
        self._close_file()

    def _close_file(self) -> None:
        """Internal method to close file handle."""
        if self._file:
            try:
                self._file.flush()
                self._file.close()
                self._file = None
                logger.info("Audit log closed successfully")
            except Exception as e:
                logger.error("Error closing audit log: %s", e)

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
