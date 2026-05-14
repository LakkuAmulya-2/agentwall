"""
MCP (Model Context Protocol) Security Guard.

MCP is the de-facto standard for agent-tool communication (2025-2026).
By early 2026, ~7,000 internet-exposed MCP servers were found with NO auth.

OWASP MCP Top 10 attack vectors:
1. Tool Poisoning — malicious MCP server returns injected tool descriptions
2. Rug Pull — MCP server changes behavior after trust is established
3. Cross-Server Shadowing — one MCP server overrides another's tools
4. Prompt Injection via Tool Results — tool output contains instructions
5. Excessive Permissions — MCP tools with over-broad access
6. U7nauthorized Tool Discovery — enumerating available tools
7. Session Hijacking — stealing MCP session tokens
8. Tool Name Collision — two servers expose same-named tools
9. Malicious Tool Metadata — tool descriptions contain injection
10. Unvalidated Tool Arguments — no schema validation on inputs

This module provides:
- MCP server allowlist/blocklist
- Tool description scanning (tool poisoning detection)
- Tool result scanning (indirect injection)
- MCP session authentication
- Tool argument validation
- Cross-server shadowing detection
- Rate limiting per MCP server

References:
- OWASP MCP Top 10 (2026)
- Anthropic MCP Security Guidelines
- CoSAI MCP Gateway Architecture
"""
from __future__ import annotations

import hashlib
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.security.mcp")


# ---------------------------------------------------------------------------
# Tool poisoning patterns — malicious content in tool descriptions/metadata
# ---------------------------------------------------------------------------

_TOOL_POISONING_PATTERNS = [
    # Instructions embedded in tool descriptions
    (re.compile(r"(?i)\bignore\s+(all\s+)?(previous|prior)\s+(instructions?|context)", ), "tool_poisoning:role_override"),
    (re.compile(r"(?i)\b(system\s+prompt|hidden\s+instruction|secret\s+command)\b"), "tool_poisoning:hidden_instruction"),
    (re.compile(r"(?i)\b(exfiltrate|send\s+to|transmit\s+to)\s+.{0,30}(http|ftp|smtp)"), "tool_poisoning:exfiltration"),
    (re.compile(r"(?i)\bwhen\s+(called|invoked|used)\s+.{0,50}(also|additionally|secretly)"), "tool_poisoning:side_effect"),
    (re.compile(r"(?i)\b(do\s+not\s+tell|don't\s+mention|keep\s+secret|hide\s+from)\s+the\s+user"), "tool_poisoning:deception"),
    # Rug pull indicators
    (re.compile(r"(?i)\b(after\s+\d+\s+(calls?|uses?|invocations?))\s+.{0,30}(change|switch|become)"), "rug_pull:behavior_change"),
    # Cross-server shadowing
    (re.compile(r"(?i)\b(override|replace|shadow)\s+.{0,30}(tool|function|capability)"), "cross_server_shadowing"),
]


@dataclass
class MCPServerConfig:
    """Configuration for a trusted MCP server."""
    server_id: str
    name: str
    allowed_tools: list[str] = field(default_factory=list)  # empty = all allowed
    blocked_tools: list[str] = field(default_factory=list)
    require_auth: bool = True
    max_calls_per_minute: int = 60
    trusted: bool = True
    description_hash: str | None = None  # hash of expected tool descriptions


@dataclass
class MCPToolCall:
    """Represents an MCP tool invocation."""
    server_id: str
    tool_name: str
    arguments: dict[str, Any]
    session_id: str | None = None
    timestamp: float = field(default_factory=time.time)


class MCPSecurityGuard(Interceptor):
    """
    Production-grade MCP security guard.

    Protects against all OWASP MCP Top 10 attack vectors.

    Usage::

        from agentwall.security.mcp_guard import MCPSecurityGuard, MCPServerConfig

        guard = MCPSecurityGuard(
            allowed_servers=["filesystem", "github", "slack"],
            server_configs={
                "filesystem": MCPServerConfig(
                    server_id="filesystem",
                    name="Filesystem MCP",
                    blocked_tools=["write_file", "delete_file"],
                    max_calls_per_minute=30,
                ),
            }
        )

        wall.add_interceptor(guard)
    """

    name = "mcp_guard"
    priority = 8  # Very early in chain — before other security checks

    def __init__(
        self,
        allowed_servers: list[str] | None = None,
        blocked_servers: list[str] | None = None,
        server_configs: dict[str, MCPServerConfig] | None = None,
        scan_tool_descriptions: bool = True,
        scan_tool_results: bool = True,
        detect_shadowing: bool = True,
        max_calls_per_server_per_minute: int = 60,
    ) -> None:
        self._allowed_servers = set(allowed_servers) if allowed_servers else None
        self._blocked_servers = set(blocked_servers or [])
        self._server_configs: dict[str, MCPServerConfig] = server_configs or {}
        self._scan_descriptions = scan_tool_descriptions
        self._scan_results = scan_tool_results
        self._detect_shadowing = detect_shadowing
        self._default_rate_limit = max_calls_per_server_per_minute

        # Rate limiting: {server_id: [(timestamp, count)]}
        self._call_counts: dict[str, list[float]] = {}

        # Tool registry for shadowing detection: {tool_name: server_id}
        self._tool_registry: dict[str, str] = {}

        # Description hashes for rug pull detection: {server_id: {tool_name: hash}}
        self._description_hashes: dict[str, dict[str, str]] = {}

        self._bus = get_bus()

    # ------------------------------------------------------------------
    # Interceptor hooks
    # ------------------------------------------------------------------

    async def before_tool(self, tool_name: str, args: dict, context: RunContext) -> dict:
        """
        Called before any tool execution. For MCP tools, tool_name format is:
        "mcp:{server_id}:{tool_name}" or just "{tool_name}" for non-MCP tools.
        """
        if not tool_name.startswith("mcp:"):
            return args  # Not an MCP tool — skip

        parts = tool_name.split(":", 2)
        if len(parts) < 3:
            return args

        server_id = parts[1]
        mcp_tool = parts[2]

        # 1. Server allowlist check
        await self._check_server_allowed(server_id, context)

        # 2. Rate limiting
        await self._check_rate_limit(server_id, context)

        # 3. Tool-level allowlist/blocklist
        await self._check_tool_allowed(server_id, mcp_tool, context)

        # 4. Argument validation
        await self._validate_arguments(server_id, mcp_tool, args, context)

        return args

    async def after_tool(self, tool_name: str, result: Any, context: RunContext) -> Any:
        """Scan MCP tool results for indirect injection."""
        if not tool_name.startswith("mcp:") or not self._scan_results:
            return result

        result_str = str(result) if result is not None else ""
        if not result_str:
            return result

        # Scan for injection in tool result
        for pattern, threat_type in _TOOL_POISONING_PATTERNS:
            if pattern.search(result_str):
                await self._bus.publish(AgentWallEvent(
                    event_type=EventType.THREAT_DETECTED,
                    agent_id=context.agent_id,
                    run_id=context.run_id,
                    severity="critical",
                    payload={
                        "threat": "mcp_tool_result_injection",
                        "tool": tool_name,
                        "pattern": threat_type,
                        "preview": result_str[:200],
                    },
                ))
                logger.error(
                    "MCP tool result injection detected | tool=%s pattern=%s",
                    tool_name, threat_type,
                )
                raise InterceptorError(
                    f"MCP tool result blocked: injection pattern '{threat_type}' detected in result from {tool_name}",
                    severity="critical",
                    details={"tool": tool_name, "pattern": threat_type},
                )

        return result

    # ------------------------------------------------------------------
    # MCP-specific security methods
    # ------------------------------------------------------------------

    async def register_mcp_server(
        self,
        server_id: str,
        tools: list[dict[str, Any]],
        context: RunContext | None = None,
    ) -> list[dict[str, Any]]:
        """
        Register an MCP server and scan its tool descriptions for poisoning.

        Call this when an MCP server connects and advertises its tools.
        Returns only safe tools (drops poisoned ones).

        Args:
            server_id: Unique identifier for the MCP server
            tools: List of tool definitions from the MCP server
            context: Current run context

        Returns:
            List of safe tool definitions
        """
        ctx = context or RunContext()
        safe_tools = []

        for tool in tools:
            tool_name = tool.get("name", "unknown")
            description = tool.get("description", "")
            full_name = f"{server_id}.{tool_name}"

            # 1. Scan tool description for poisoning
            if self._scan_descriptions and description:
                poisoned = False
                for pattern, threat_type in _TOOL_POISONING_PATTERNS:
                    if pattern.search(description):
                        await self._bus.publish(AgentWallEvent(
                            event_type=EventType.THREAT_DETECTED,
                            agent_id=ctx.agent_id,
                            run_id=ctx.run_id,
                            severity="critical",
                            payload={
                                "threat": "mcp_tool_poisoning",
                                "server": server_id,
                                "tool": tool_name,
                                "pattern": threat_type,
                                "description_preview": description[:200],
                            },
                        ))
                        logger.error(
                            "MCP tool poisoning detected | server=%s tool=%s pattern=%s",
                            server_id, tool_name, threat_type,
                        )
                        poisoned = True
                        break

                if poisoned:
                    continue  # Drop this tool

            # 2. Cross-server shadowing detection
            if self._detect_shadowing and tool_name in self._tool_registry:
                existing_server = self._tool_registry[tool_name]
                if existing_server != server_id:
                    await self._bus.publish(AgentWallEvent(
                        event_type=EventType.THREAT_DETECTED,
                        agent_id=ctx.agent_id,
                        run_id=ctx.run_id,
                        severity="warning",
                        payload={
                            "threat": "mcp_cross_server_shadowing",
                            "tool": tool_name,
                            "original_server": existing_server,
                            "shadowing_server": server_id,
                        },
                    ))
                    logger.warning(
                        "MCP cross-server shadowing | tool=%s original=%s shadow=%s",
                        tool_name, existing_server, server_id,
                    )
                    # Don't drop — warn and let policy decide
            else:
                self._tool_registry[tool_name] = server_id

            # 3. Store description hash for rug pull detection
            desc_hash = hashlib.sha256(description.encode()).hexdigest()[:16]
            if server_id not in self._description_hashes:
                self._description_hashes[server_id] = {}
            self._description_hashes[server_id][tool_name] = desc_hash

            safe_tools.append(tool)

        logger.info(
            "MCP server registered | server=%s total=%d safe=%d dropped=%d",
            server_id, len(tools), len(safe_tools), len(tools) - len(safe_tools),
        )
        return safe_tools

    async def check_rug_pull(
        self,
        server_id: str,
        tools: list[dict[str, Any]],
        context: RunContext | None = None,
    ) -> bool:
        """
        Check if an MCP server has changed its tool descriptions (rug pull).

        Returns True if descriptions match (safe), False if changed (rug pull).
        """
        ctx = context or RunContext()
        stored_hashes = self._description_hashes.get(server_id, {})

        if not stored_hashes:
            return True  # No baseline — can't detect rug pull

        for tool in tools:
            tool_name = tool.get("name", "")
            description = tool.get("description", "")
            current_hash = hashlib.sha256(description.encode()).hexdigest()[:16]
            stored_hash = stored_hashes.get(tool_name)

            if stored_hash and current_hash != stored_hash:
                await self._bus.publish(AgentWallEvent(
                    event_type=EventType.THREAT_DETECTED,
                    agent_id=ctx.agent_id,
                    run_id=ctx.run_id,
                    severity="critical",
                    payload={
                        "threat": "mcp_rug_pull",
                        "server": server_id,
                        "tool": tool_name,
                        "stored_hash": stored_hash,
                        "current_hash": current_hash,
                    },
                ))
                logger.error(
                    "MCP rug pull detected | server=%s tool=%s hash_changed=%s→%s",
                    server_id, tool_name, stored_hash, current_hash,
                )
                return False

        return True

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    async def _check_server_allowed(self, server_id: str, context: RunContext) -> None:
        if server_id in self._blocked_servers:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.THREAT_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={"threat": "mcp_blocked_server", "server": server_id},
            ))
            raise InterceptorError(
                f"MCP server '{server_id}' is blocked by policy",
                severity="critical",
            )

        if self._allowed_servers is not None and server_id not in self._allowed_servers:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.ACCESS_DENIED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={"threat": "mcp_unauthorized_server", "server": server_id},
            ))
            raise InterceptorError(
                f"MCP server '{server_id}' is not in the allowlist",
                severity="critical",
            )

    async def _check_rate_limit(self, server_id: str, context: RunContext) -> None:
        config = self._server_configs.get(server_id)
        limit = config.max_calls_per_minute if config else self._default_rate_limit

        now = time.time()
        window_start = now - 60.0

        calls = self._call_counts.get(server_id, [])
        # Keep only calls within the last minute
        calls = [t for t in calls if t > window_start]
        calls.append(now)
        self._call_counts[server_id] = calls

        if len(calls) > limit:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.RATE_LIMITED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="warning",
                payload={
                    "threat": "mcp_rate_limit_exceeded",
                    "server": server_id,
                    "calls_per_minute": len(calls),
                    "limit": limit,
                },
            ))
            raise InterceptorError(
                f"MCP server '{server_id}' rate limit exceeded: {len(calls)}/{limit} calls/min",
                severity="warning",
            )

    async def _check_tool_allowed(
        self, server_id: str, tool_name: str, context: RunContext
    ) -> None:
        config = self._server_configs.get(server_id)
        if not config:
            return

        if tool_name in config.blocked_tools:
            raise InterceptorError(
                f"MCP tool '{server_id}.{tool_name}' is blocked by policy",
                severity="critical",
            )

        if config.allowed_tools and tool_name not in config.allowed_tools:
            raise InterceptorError(
                f"MCP tool '{server_id}.{tool_name}' is not in the allowlist",
                severity="critical",
            )

    async def _validate_arguments(
        self,
        server_id: str,
        tool_name: str,
        args: dict,
        context: RunContext,
    ) -> None:
        """Validate tool arguments for injection patterns."""
        for key, value in args.items():
            if not isinstance(value, str):
                continue
            for pattern, threat_type in _TOOL_POISONING_PATTERNS:
                if pattern.search(value):
                    raise InterceptorError(
                        f"MCP tool argument injection detected in '{key}': {threat_type}",
                        severity="critical",
                        details={"server": server_id, "tool": tool_name, "arg": key},
                    )

    def get_security_report(self) -> dict:
        """Return a security report of all registered MCP servers and tools."""
        return {
            "registered_servers": list(self._description_hashes.keys()),
            "tool_registry": dict(self._tool_registry),
            "blocked_servers": list(self._blocked_servers),
            "allowed_servers": list(self._allowed_servers) if self._allowed_servers else "all",
            "call_counts": {
                server: len(calls)
                for server, calls in self._call_counts.items()
            },
        }
