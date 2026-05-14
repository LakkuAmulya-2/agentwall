"""
Taint tracking and exfiltration prevention.

When an agent reads or accesses a sensitive file, the run is marked as tainted.
Outbound network-style operations are blocked for tainted runs to prevent exfiltration.
"""
from __future__ import annotations

import logging
import re
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.security.taint")

_SENSITIVE_FILE_PATTERNS = [
    r"\.env$",
    r"id_rsa$",
    r"id_ecdsa$",
    r"ssh/",
    r"ssh_key",
    r"private[_-]?key",
    r"credentials?",
    r"password",
]

_OUTBOUND_TOOL_PATTERNS = [
    r"^http(_request)?$",
    r"^fetch(_url)?$",
    r"^post(_webhook)?$",
    r"^send(_email|_message)?$",
    r"^web_search$",
    r"^query_database$",
    r"^mcp:.*$",
    r"^upload$",
    r"^download$",
    r"^slack_.*$",
    r"^discord_.*$",
]

_SENSITIVE_READ_TOOLS = [
    r"^read_file$",
    r"^open_file$",
    r"^load_file$",
    r"^read_env$",
    r"^read_secret$",
    r"^filesystem:read$",
    r"^filesystem.open$",
]

_COMPILED_SENSITIVE_PATTERNS = [re.compile(p, re.I) for p in _SENSITIVE_FILE_PATTERNS]
_COMPILED_OUTBOUND_PATTERNS = [re.compile(p, re.I) for p in _OUTBOUND_TOOL_PATTERNS]
_COMPILED_READ_PATTERNS = [re.compile(p, re.I) for p in _SENSITIVE_READ_TOOLS]


def _matches_any(patterns: list[re.Pattern], value: str) -> bool:
    return any(p.search(value) for p in patterns)


class TaintGuard(Interceptor):
    name = "taint_guard"
    priority = 7

    def __init__(self) -> None:
        self._bus = get_bus()

    async def before_tool(self, tool_name: str, args: dict, context: RunContext) -> dict:
        if context.killed:
            raise InterceptorError(
                f"Run {context.run_id} has been killed: {context.kill_reason}",
                severity="critical",
            )

        if self._should_taint_tool(tool_name, args):
            reason = f"sensitive file access by tool {tool_name}"
            await context.mark_tainted(reason)
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.THREAT_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={
                    "threat": "taint_tracking",
                    "tool": tool_name,
                    "reason": reason,
                    "args_preview": {k: str(v)[:80] for k, v in args.items()},
                },
            ))
            logger.warning("Taint tracked | run=%s tool=%s reason=%s", context.run_id[:8], tool_name, reason)

        if context.tainted and self._is_outbound_tool(tool_name):
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.ACCESS_DENIED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={
                    "threat": "taint_exfiltration_block",
                    "tool": tool_name,
                    "taint_sources": context.taint_sources,
                },
            ))
            raise InterceptorError(
                f"Outbound operation '{tool_name}' blocked because run is tainted ({', '.join(context.taint_sources)})",
                severity="critical",
                details={"tool": tool_name, "taint_sources": context.taint_sources},
            )

        return args

    async def after_tool(self, tool_name: str, result: Any, context: RunContext) -> Any:
        if isinstance(result, str) and self._should_taint_result(result):
            reason = f"sensitive output from {tool_name}"
            await context.mark_tainted(reason)
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.THREAT_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={
                    "threat": "taint_tracking_output",
                    "tool": tool_name,
                    "reason": reason,
                },
            ))
        return result

    def _should_taint_tool(self, tool_name: str, args: dict[str, Any]) -> bool:
        if _matches_any(_COMPILED_READ_PATTERNS, tool_name):
            path = str(args.get("path", "") or args.get("file", "") or args.get("filename", ""))
            if path and _matches_any(_COMPILED_SENSITIVE_PATTERNS, path):
                return True
        return False

    def _is_outbound_tool(self, tool_name: str) -> bool:
        return _matches_any(_COMPILED_OUTBOUND_PATTERNS, tool_name)

    def _should_taint_result(self, result: str) -> bool:
        return bool(re.search(r"(?i)(secret|api[_\-]?key|token|password|private\s+key|ssh|\.env)", result))
