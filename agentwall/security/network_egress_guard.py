"""
Network Egress Firewall — SSRF & unauthorized outbound connection protection.

Prevents agents from:
- Reaching internal cloud metadata endpoints (AWS/GCP/Azure IMDS)
- Connecting to RFC-1918 private IP ranges (SSRF)
- Calling unapproved external domains
- Using DNS rebinding to escape domain allowlists
- Exfiltrating data via HTTP covert channels

OWASP Top 10 LLM: LLM07 — Insecure Plugin Design
OWASP Agentic Top 10: AA03 — Uncontrolled Resource Access
"""
from __future__ import annotations

import ipaddress
import logging
import re
import socket
from urllib.parse import urlparse

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.security.network_egress")

# Cloud metadata endpoints — block unconditionally
_BLOCKED_METADATA_HOSTS = frozenset({
    "169.254.169.254",   # AWS / Azure / GCP IMDS
    "fd00:ec2::254",     # AWS IMDS IPv6
    "metadata.google.internal",
    "metadata.goog",
    "169.254.170.2",     # ECS container credentials
})

# RFC-1918 private + loopback + link-local ranges
_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("169.254.0.0/16"),  # link-local
]

# Tool argument keys that may contain URLs
_URL_ARG_KEYS = frozenset({
    "url", "endpoint", "uri", "href", "link", "host", "destination",
    "target", "webhook", "callback", "redirect",
})


def _is_private_ip(ip_str: str) -> bool:
    """Return True if ip_str is in any private/loopback/link-local range."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        return False


def _resolve_host(hostname: str) -> list[str]:
    """Resolve hostname to IP addresses (for DNS rebinding protection)."""
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        return list({info[4][0] for info in infos})
    except socket.gaierror:
        return []


def _extract_urls_from_args(args: dict) -> list[str]:
    """Recursively extract URL strings from tool arguments."""
    urls: list[str] = []
    for key, value in args.items():
        if isinstance(value, str) and key.lower() in _URL_ARG_KEYS:
            if value.startswith(("http://", "https://", "ftp://", "//")):
                urls.append(value)
        elif isinstance(value, dict):
            urls.extend(_extract_urls_from_args(value))
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    urls.extend(_extract_urls_from_args(item))
                elif isinstance(item, str) and item.startswith(("http://", "https://")):
                    urls.append(item)
    return urls


class NetworkEgressGuard(Interceptor):
    """
    Firewall for outbound network requests made by agent tools.

    Usage::

        guard = NetworkEgressGuard(
            allowed_domains=["api.openai.com", "*.github.com"],
            block_private_ranges=True,
            resolve_dns=True,  # DNS rebinding protection
        )
        wall.add_interceptor(guard)
    """

    name = "network_egress_guard"
    priority = 14  # runs before tool validation

    def __init__(
        self,
        allowed_domains: list[str] | None = None,
        blocked_domains: list[str] | None = None,
        block_private_ranges: bool = True,
        block_metadata_endpoints: bool = True,
        resolve_dns: bool = True,
        allow_http: bool = False,  # Block plain HTTP by default
    ) -> None:
        self._allowed_domains = allowed_domains  # None = all allowed
        self._blocked_domains = set(blocked_domains or [])
        self._block_private = block_private_ranges
        self._block_metadata = block_metadata_endpoints
        self._resolve_dns = resolve_dns
        self._allow_http = allow_http
        self._bus = get_bus()

        # Compile wildcard domain patterns
        self._allowed_patterns: list[re.Pattern] | None = None
        if allowed_domains:
            self._allowed_patterns = []
            for domain in allowed_domains:
                # Convert *.example.com to regex
                escaped = re.escape(domain).replace(r"\*\.", r"([a-zA-Z0-9\-]+\.)")
                self._allowed_patterns.append(re.compile(f"^{escaped}$", re.IGNORECASE))

    def _is_domain_allowed(self, hostname: str) -> bool:
        if self._allowed_patterns is None:
            return True  # No allowlist = all allowed
        return any(p.match(hostname) for p in self._allowed_patterns)

    def _is_domain_blocked(self, hostname: str) -> bool:
        return hostname.lower() in self._blocked_domains

    async def before_tool(self, tool_name: str, args: dict, context: RunContext) -> dict:
        urls = _extract_urls_from_args(args)

        for url in urls:
            await self._check_url(url, tool_name, context)

        return args

    async def _check_url(self, url: str, tool_name: str, context: RunContext) -> None:
        try:
            parsed = urlparse(url)
        except ValueError as exc:
            logger.warning("Invalid URL format for network egress guard: %s (%s)", url[:100], exc)
            raise InterceptorError(
                f"Invalid URL format: {url}",
                severity="critical",
                details={"url": url[:200], "tool": tool_name},
            )
        except Exception as exc:
            logger.warning("Unexpected URL parse failure: %s (%s)", url[:100], exc)
            return

        scheme = parsed.scheme.lower()
        hostname = parsed.hostname or ""

        # Block metadata endpoints first (highest priority check)
        if self._block_metadata and hostname in _BLOCKED_METADATA_HOSTS:
            await self._block(
                url, tool_name, context, "metadata_endpoint_blocked",
                f"Cloud metadata endpoint access denied: {hostname}",
            )

        # Block plain HTTP (unencrypted)
        if not self._allow_http and scheme == "http":
            await self._block(
                url, tool_name, context, "plain_http_blocked",
                "Plain HTTP not allowed — use HTTPS to prevent MITM",
            )

        # Direct IP check
        if self._block_private:
            try:
                ip = ipaddress.ip_address(hostname)
                if any(ip in net for net in _PRIVATE_NETWORKS):
                    await self._block(
                        url, tool_name, context, "ssrf_private_ip",
                        f"SSRF: private/loopback IP blocked: {hostname}",
                    )
            except ValueError:
                pass  # Not an IP — it's a hostname

        # Domain allowlist check
        if not self._is_domain_allowed(hostname):
            await self._block(
                url, tool_name, context, "domain_not_allowed",
                f"Domain '{hostname}' is not in the allowed list",
            )

        # Blocked domain check
        if self._is_domain_blocked(hostname):
            await self._block(
                url, tool_name, context, "domain_blocked",
                f"Domain '{hostname}' is explicitly blocked",
            )

        # DNS rebinding protection — resolve and check resolved IPs
        if self._resolve_dns and hostname and not hostname.replace(".", "").isdigit():
            resolved_ips = _resolve_host(hostname)
            for ip in resolved_ips:
                if _is_private_ip(ip):
                    await self._block(
                        url, tool_name, context, "dns_rebinding",
                        f"DNS rebinding detected: '{hostname}' resolved to private IP {ip}",
                    )
                if ip in _BLOCKED_METADATA_HOSTS:
                    await self._block(
                        url, tool_name, context, "dns_rebinding_metadata",
                        f"DNS rebinding to metadata endpoint: '{hostname}' → {ip}",
                    )

    async def _block(
        self,
        url: str,
        tool_name: str,
        context: RunContext,
        threat_type: str,
        message: str,
    ) -> None:
        await self._bus.publish(AgentWallEvent(
            event_type=EventType.THREAT_DETECTED,
            agent_id=context.agent_id,
            run_id=context.run_id,
            severity="critical",
            payload={
                "threat": threat_type,
                "url": url[:200],
                "tool": tool_name,
                "message": message,
            },
        ))
        await context.record_threat(threat_type, {"url": url[:200], "tool": tool_name})
        logger.warning("Network egress blocked | %s | url=%s", threat_type, url[:100])
        raise InterceptorError(message, severity="critical", details={"threat": threat_type, "url": url[:200]})
