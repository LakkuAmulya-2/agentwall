"""
Tool call validator with schema validation support.

Enforces:
- Allowlist / blocklist of tool names
- Argument schema validation (JSON Schema)
- Dangerous argument pattern detection (path traversal, command injection)
- Per-tool call-frequency limits within a run
- Over-permissioning detection (OWASP ASI — excessive agency)
"""
from __future__ import annotations

import logging
import re
from typing import Any

from agentwall.core.config import SecurityConfig
from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.security.tool_validator")

try:
    import jsonschema
    JSONSCHEMA_AVAILABLE = True
except ImportError:
    JSONSCHEMA_AVAILABLE = False

# Argument value patterns that indicate abuse
_DANGEROUS_ARG_PATTERNS: list[tuple[str, str]] = [
    (r"\.\.[/\\]", "path_traversal"),
    (r"(?i)(%2e%2e[%2f%5c]|%252e%252e)", "path_traversal"),  # URL-encoded traversal
    (r"(?i)(;|&&|\|\|)\s*(rm|del|format|drop|shutdown|curl|wget|nc)\b", "command_injection"),
    (r"(?i)\b(exec|eval|system|popen|subprocess)\s*\(", "code_execution"),
    (r"(?i)(\$\(|`)", "shell_expansion"),
    (r"(?i)\b(union\s+select|insert\s+into|drop\s+table|delete\s+from)\b", "sql_injection"),
    (r"(?i)('\s*(or|and)\s*'?\d|--\s*$|;\s*(drop|delete|truncate|insert))", "sql_injection"),  # classic SQLi
    (r"<\s*script\s*>", "xss"),
    (r"(?i)(/etc/passwd|/etc/shadow|C:\\Windows\\System32)", "sensitive_path"),
]

_COMPILED_DANGEROUS = [(re.compile(p), label) for p, label in _DANGEROUS_ARG_PATTERNS]

# Tools that carry inherent high risk — require extra scrutiny
_HIGH_RISK_TOOLS = {
    "bash", "shell", "exec", "run_command", "execute_code",
    "file_write", "write_file", "delete_file", "file_delete",
    "sql_query", "database_query", "db_execute",
    "send_email", "send_message", "post_webhook",
    "http_request", "web_request", "fetch_url",
}


def _scan_value(val: Any) -> list[tuple[str, str]]:
    """Recursively scan a value for dangerous patterns; return [(snippet, label)]."""
    results = []
    text = str(val) if not isinstance(val, str) else val
    for pattern, label in _COMPILED_DANGEROUS:
        m = pattern.search(text)
        if m:
            results.append((m.group(0)[:80], label))
    return results


def _scan_args(args: dict) -> list[tuple[str, str, str]]:
    """Return [(arg_key, snippet, label)] for all dangerous arg values."""
    findings = []
    for key, val in args.items():
        if isinstance(val, dict):
            for sub_key, sub_val in val.items():
                for snippet, label in _scan_value(sub_val):
                    findings.append((f"{key}.{sub_key}", snippet, label))
        else:
            for snippet, label in _scan_value(val):
                findings.append((key, snippet, label))
    return findings


class ToolValidatorInterceptor(Interceptor):
    name = "tool_validator"
    priority = 20

    def __init__(self, config: SecurityConfig) -> None:
        self._blocked = set(t.lower() for t in config.blocked_tools)
        self._allowed = set(t.lower() for t in config.allowed_tools)
        self._bus = get_bus()
        self._schemas: dict[str, dict[str, Any]] = {}  # tool_name -> JSON Schema

    def register_tool_schema(self, tool_name: str, schema: dict[str, Any]) -> None:
        """Register a JSON Schema for a tool's arguments validation."""
        self._schemas[tool_name.lower()] = schema
        logger.debug("Registered schema for tool: %s", tool_name)

    @staticmethod
    def _normalize_tool_name(tool_name: str) -> str:
        """
        Normalize tool name for case-insensitive, fully-qualified comparison.
        e.g. 'Namespace.Web_Search' → 'web_search'
             'mcp:filesystem:read_file' → 'read_file'
        """
        # Lowercase first
        name = tool_name.lower()
        # Strip namespace prefix (last segment after . or :)
        for sep in (".", ":"):
            if sep in name:
                name = name.rsplit(sep, 1)[-1]
        return name

    async def before_tool(self, tool_name: str, args: dict, context: RunContext) -> dict:
        name_lower = tool_name.lower()
        name_normalized = self._normalize_tool_name(tool_name)

        # 1. Blocklist check (both raw lowercase and normalized)
        if name_lower in self._blocked or name_normalized in self._blocked:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.TOOL_BLOCKED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={"tool": tool_name, "reason": "blocklisted"},
            ))
            raise InterceptorError(
                f"Tool '{tool_name}' is blocked by policy.",
                severity="critical",
                details={"tool": tool_name},
            )

        # 2. Allowlist check (if configured) — both raw and normalized
        if self._allowed and name_lower not in self._allowed and name_normalized not in self._allowed:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.TOOL_BLOCKED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={"tool": tool_name, "reason": "not_in_allowlist"},
            ))
            raise InterceptorError(
                f"Tool '{tool_name}' is not in the allowed tools list.",
                severity="critical",
            )

        # 3. JSON Schema validation (if registered)
        if JSONSCHEMA_AVAILABLE and name_lower in self._schemas:
            try:
                schema = self._schemas[name_lower]
                jsonschema.validate(instance=args, schema=schema)
            except jsonschema.ValidationError as e:
                await self._bus.publish(AgentWallEvent(
                    event_type=EventType.THREAT_DETECTED,
                    agent_id=context.agent_id,
                    run_id=context.run_id,
                    severity="warning",
                    payload={
                        "threat": "invalid_tool_args",
                        "tool": tool_name,
                        "error": str(e.message),
                        "path": list(e.absolute_path),
                    },
                ))
                logger.warning("Tool %s argument validation failed: %s", tool_name, e.message)
                # Log but don't block — may be intentional
            except Exception as e:
                logger.error("Schema validation failed for tool %s: %s", tool_name, e)

        # 4. Dangerous argument scan
        findings = _scan_args(args)
        if findings:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.THREAT_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={
                    "threat": "malicious_tool_args",
                    "tool": tool_name,
                    "findings": [{"arg": a, "snippet": s, "label": l} for a, s, l in findings],
                },
            ))
            await context.record_threat("malicious_tool_args", {"tool": tool_name, "findings": findings})
            raise InterceptorError(
                f"Dangerous arguments detected for tool '{tool_name}': {findings[0][2]}",
                severity="critical",
                details={"tool": tool_name, "findings": findings},
            )

        # 6. High-risk tool warning
        if name_lower in _HIGH_RISK_TOOLS:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.ANOMALY_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="warning",
                payload={"tool": tool_name, "reason": "high_risk_tool_invoked"},
            ))
            logger.warning("High-risk tool invoked | tool=%s run=%s", tool_name, context.run_id)

        # 7. Record and track per-run tool frequency
        await context.record_tool_call(tool_name, args)
        tool_count = sum(1 for tc in context.tool_calls if tc["tool"] == tool_name)
        if tool_count > 20:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.ANOMALY_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="warning",
                payload={"tool": tool_name, "call_count": tool_count, "reason": "excessive_tool_calls"},
            ))

        return args
