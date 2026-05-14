"""
AgentWall Community Hub and Policy Registry.

Allows users to share, discover, and download security policies from the community.
Production-ready stub that can connect to a centralized hub service.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

logger = logging.getLogger("agentwall.hub.registry")


@dataclass
class PolicyMetadata:
    """Metadata for a community policy."""
    id: str
    name: str
    description: str
    author: str
    version: str
    category: str  # security, safety, governance, compliance
    tags: list[str]
    downloads: int
    rating: float  # 1-5
    published_at: str
    last_updated: str
    compatible_versions: list[str]  # AgentWall versions


@dataclass
class CommunityPolicy:
    """A policy shared in the community."""
    metadata: PolicyMetadata
    content: str  # YAML policy content
    readme: str
    source_url: str | None = None


class PolicyRegistry:
    """Local registry of community policies."""

    def __init__(self, registry_dir: str = "./agentwall_policies") -> None:
        self._dir = Path(registry_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._metadata_file = self._dir / "registry.json"
        self._registry: dict[str, PolicyMetadata] = self._load_registry()

    def _load_registry(self) -> dict[str, PolicyMetadata]:
        """Load registry from disk."""
        if not self._metadata_file.exists():
            return {}
        try:
            data = json.loads(self._metadata_file.read_text(encoding="utf-8"))
            return {
                policy_id: PolicyMetadata(**p)
                for policy_id, p in data.items()
            }
        except Exception as e:
            logger.error("Failed to load registry: %s", e)
            return {}

    def _save_registry(self) -> None:
        """Save registry to disk."""
        data = {
            policy_id: asdict(meta)
            for policy_id, meta in self._registry.items()
        }
        self._metadata_file.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")

    def register_local_policy(
        self,
        name: str,
        description: str,
        policy_yaml: str,
        category: str = "security",
        tags: list[str] | None = None,
        readme: str = "",
    ) -> str:
        """Register a local policy in the community registry."""
        policy_id = str(uuid4())[:12]
        now = datetime.now(timezone.utc).isoformat()

        metadata = PolicyMetadata(
            id=policy_id,
            name=name,
            description=description,
            author="local",
            version="1.0.0",
            category=category,
            tags=tags or [],
            downloads=0,
            rating=0,
            published_at=now,
            last_updated=now,
            compatible_versions=["*"],
        )

        # Save policy YAML
        policy_path = self._dir / f"{policy_id}.yaml"
        policy_path.write_text(policy_yaml, encoding="utf-8")

        # Save README
        readme_path = self._dir / f"{policy_id}.md"
        readme_path.write_text(readme, encoding="utf-8")

        # Update registry
        self._registry[policy_id] = metadata
        self._save_registry()

        logger.info("Policy registered | id=%s name=%s", policy_id, name)
        return policy_id

    def get_policy(self, policy_id: str) -> CommunityPolicy | None:
        """Get a policy by ID."""
        metadata = self._registry.get(policy_id)
        if not metadata:
            return None

        policy_path = self._dir / f"{policy_id}.yaml"
        readme_path = self._dir / f"{policy_id}.md"

        if not policy_path.exists():
            logger.warning("Policy YAML not found: %s", policy_id)
            return None

        policy_content = policy_path.read_text(encoding="utf-8")
        readme = readme_path.read_text(encoding="utf-8") if readme_path.exists() else ""

        return CommunityPolicy(
            metadata=metadata,
            content=policy_content,
            readme=readme,
            source_url=None,
        )

    def list_policies(
        self,
        category: str | None = None,
        tag: str | None = None,
    ) -> list[PolicyMetadata]:
        """List available policies."""
        policies = list(self._registry.values())
        if category:
            policies = [p for p in policies if p.category == category]
        if tag:
            policies = [p for p in policies if tag in p.tags]
        return sorted(policies, key=lambda p: p.rating, reverse=True)

    def export_policy(self, policy_id: str, output_dir: str) -> str:
        """Export a policy to a directory."""
        policy = self.get_policy(policy_id)
        if not policy:
            raise ValueError(f"Policy not found: {policy_id}")

        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)

        # Write policy YAML
        policy_file = output_path / f"{policy_id}.yaml"
        policy_file.write_text(policy.content, encoding="utf-8")

        # Write metadata
        meta_file = output_path / f"{policy_id}.json"
        meta_file.write_text(json.dumps(asdict(policy.metadata), indent=2, default=str), encoding="utf-8")

        # Write README
        readme_file = output_path / f"{policy_id}.md"
        readme_file.write_text(policy.readme, encoding="utf-8")

        logger.info("Policy exported | id=%s path=%s", policy_id, output_path)
        return str(policy_file)


class CommunityHubClient:
    """Client for connecting to AgentWall Community Hub (optional centralized service)."""

    def __init__(self, hub_url: str | None = None) -> None:
        self._hub_url = hub_url or "https://hub.agentwall.ai"
        self._enabled = hub_url is not None

    async def search_policies(
        self,
        query: str,
        category: str | None = None,
        tags: list[str] | None = None,
    ) -> list[PolicyMetadata]:
        """Search for policies in the community hub."""
        if not self._enabled:
            logger.debug("Hub client disabled — set AGENTWALL_HUB_URL to enable")
            return []

        try:
            import aiohttp
            async with aiohttp.ClientSession() as session:
                params = {
                    "q": query,
                    "category": category,
                    "tags": ",".join(tags) if tags else "",
                }
                async with session.get(
                    f"{self._hub_url}/api/policies/search",
                    params=params,
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        return [PolicyMetadata(**p) for p in data.get("policies", [])]
        except Exception as e:
            logger.warning("Failed to search hub: %s", e)

        return []

    async def download_policy(
        self,
        policy_id: str,
        registry: PolicyRegistry,
    ) -> str:
        """Download a policy from the community hub."""
        if not self._enabled:
            logger.debug("Hub client disabled")
            return ""

        try:
            import aiohttp
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    f"{self._hub_url}/api/policies/{policy_id}/download",
                    timeout=aiohttp.ClientTimeout(total=30),
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        policy_id = registry.register_local_policy(
                            name=data.get("name", ""),
                            description=data.get("description", ""),
                            policy_yaml=data.get("content", ""),
                            category=data.get("category", "security"),
                            tags=data.get("tags", []),
                            readme=data.get("readme", ""),
                        )
                        logger.info("Policy downloaded | id=%s", policy_id)
                        return policy_id
        except Exception as e:
            logger.error("Failed to download policy from hub: %s", e)

        return ""

    async def publish_policy(
        self,
        policy_id: str,
        registry: PolicyRegistry,
        description: str = "",
    ) -> bool:
        """Publish a policy to the community hub."""
        if not self._enabled:
            logger.debug("Hub client disabled")
            return False

        policy = registry.get_policy(policy_id)
        if not policy:
            logger.error("Policy not found: %s", policy_id)
            return False

        try:
            import aiohttp
            async with aiohttp.ClientSession() as session:
                payload = {
                    "metadata": asdict(policy.metadata),
                    "content": policy.content,
                    "readme": policy.readme,
                }
                async with session.post(
                    f"{self._hub_url}/api/policies/publish",
                    json=payload,
                    timeout=aiohttp.ClientTimeout(total=30),
                ) as resp:
                    if resp.status in (200, 201):
                        logger.info("Policy published | id=%s", policy_id)
                        return True
        except Exception as e:
            logger.error("Failed to publish policy: %s", e)

        return False
