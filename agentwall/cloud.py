"""
Hybrid cloud/local support stubs for AgentWall.

This module provides the scaffolding for centralized cloud management and local
agents with a shared governance/control plane.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger("agentwall.cloud")


@dataclass
class CloudConfig:
    endpoint: str = "https://hub.agentwall.example"
    api_key: str | None = None
    use_hybrid_mode: bool = True
    sync_interval_seconds: int = 60


class CloudHub:
    """Simple local client for AgentWall Cloud / hybrid registry integration."""

    def __init__(self, config: CloudConfig | None = None) -> None:
        self.config = config or CloudConfig()

    def register_agent(self, agent_id: str, metadata: dict[str, Any] | None = None) -> None:
        logger.info("Registering agent %s to cloud control plane at %s", agent_id, self.config.endpoint)

    def sync_policies(self) -> None:
        logger.info("Syncing policies with cloud hub %s", self.config.endpoint)

    def get_dashboard_url(self) -> str:
        return self.config.endpoint.rstrip("/") + "/dashboard"
