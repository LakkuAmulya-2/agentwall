"""
Community registry and AgentWall Hub stubs.

Provides a lightweight shared policy registry and import helpers for community-shared
security, governance, and compliance policies.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class CommunityPolicy:
    id: str
    name: str
    description: str
    yaml: str
    source: str = "agentwall-hub"


class PolicyHub:
    """Local registry of community-shared security policies."""

    def __init__(self) -> None:
        self._policies: dict[str, CommunityPolicy] = {}
        self._seed_registry()

    def _seed_registry(self) -> None:
        self._policies = {
            "github-secret-protection": CommunityPolicy(
                id="github-secret-protection",
                name="GitHub Secret Protection",
                description="Block access to GitHub tokens and secrets in prompts or outputs.",
                yaml="""version: '1'
policies:
  - name: block_github_token_leaks
    description: "Prevent GitHub token leakage in tool arguments or output"
    match:
      event_type: security.pii
      tool_name: "*"
    action: deny
    severity: critical
""",
            ),
            "mcp-server-allowlist": CommunityPolicy(
                id="mcp-server-allowlist",
                name="MCP Server Allowlist",
                description="Allow only approved MCP servers and block unknown providers.",
                yaml="""version: '1'
policies:
  - name: allow_trusted_mcp_servers
    description: "Only allow calls to explicitly trusted MCP servers."
    match:
      event_type: tool.call
      tool_name: "mcp:filesystem:*"
    action: allow
    severity: warning
""",
            ),
        }

    def list_policies(self) -> list[dict[str, Any]]:
        return [vars(policy) for policy in self._policies.values()]

    def get_policy(self, policy_id: str) -> CommunityPolicy | None:
        return self._policies.get(policy_id)

    def import_policy(self, policy_id: str) -> CommunityPolicy | None:
        return self.get_policy(policy_id)
