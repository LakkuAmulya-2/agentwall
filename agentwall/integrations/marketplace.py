"""Integrations Marketplace Framework.

Community-contributed policy templates, framework integrations, and custom
interceptors for extending AgentWall functionality.
"""
from __future__ import annotations

import importlib
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from enum import Enum

logger = logging.getLogger("agentwall.integrations.marketplace")


class IntegrationCategory(str, Enum):
    """Integration categories."""

    POLICY_TEMPLATE = "policy_template"
    FRAMEWORK = "framework"
    INTERCEPTOR = "interceptor"
    OBSERVABILITY = "observability"
    ALERTING = "alerting"


@dataclass
class Integration:
    """Marketplace integration metadata."""

    name: str
    category: IntegrationCategory
    version: str
    author: str
    description: str = ""

    # Package info
    module_path: str = ""  # e.g., "agentwall_slack_integration"
    class_name: str = ""  # Class to instantiate
    config_schema: dict[str, Any] = field(default_factory=dict)

    # Dependencies
    required_packages: list[str] = field(default_factory=list)
    min_agentwall_version: str = "1.2.0"

    # Metadata
    tags: list[str] = field(default_factory=list)
    documentation_url: str = ""
    enabled: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Convert to dict."""
        return {
            "name": self.name,
            "category": self.category.value,
            "version": self.version,
            "author": self.author,
            "description": self.description,
            "module_path": self.module_path,
            "class_name": self.class_name,
            "config_schema": self.config_schema,
            "required_packages": self.required_packages,
            "min_agentwall_version": self.min_agentwall_version,
            "tags": self.tags,
            "documentation_url": self.documentation_url,
            "enabled": self.enabled,
        }


class IntegrationRegistry:
    """Registry for marketplace integrations."""

    def __init__(self) -> None:
        """Initialize registry."""
        self._integrations: dict[str, Integration] = {}
        self._loaders: dict[str, Callable] = {}

    def register(self, integration: Integration) -> "IntegrationRegistry":
        """Register an integration."""
        self._integrations[integration.name] = integration
        logger.info("Registered integration: %s (%s)", integration.name, integration.category.value)
        return self

    def register_loader(
        self, category: IntegrationCategory, loader: Callable
    ) -> "IntegrationRegistry":
        """Register custom loader for category."""
        self._loaders[category.value] = loader
        return self

    def load(self, integration_name: str) -> Any:
        """
        Dynamically load and instantiate integration.

        Returns:
            Instantiated integration object
        """
        if integration_name not in self._integrations:
            raise ValueError(f"Integration not found: {integration_name}")

        integration = self._integrations[integration_name]

        if not integration.enabled:
            raise ValueError(f"Integration disabled: {integration_name}")

        # Check dependencies
        for pkg in integration.required_packages:
            try:
                importlib.import_module(pkg)
            except ImportError:
                raise ImportError(
                    f"Integration {integration_name} requires package: {pkg}. "
                    f"Install with: pip install {pkg}"
                )

        # Load module and class
        try:
            module = importlib.import_module(integration.module_path)
            cls = getattr(module, integration.class_name)
            return cls()
        except (ImportError, AttributeError) as e:
            raise RuntimeError(
                f"Failed to load integration {integration_name}: {e}"
            )

    def list_integrations(
        self, category: IntegrationCategory | None = None
    ) -> list[Integration]:
        """List all registered integrations."""
        integrations = list(self._integrations.values())
        if category:
            integrations = [
                i for i in integrations if i.category == category
            ]
        return integrations

    def get(self, name: str) -> Integration | None:
        """Get integration by name."""
        return self._integrations.get(name)

    def to_json(self) -> str:
        """Export registry as JSON."""
        data = {
            "integrations": [
                i.to_dict() for i in self._integrations.values()
            ],
            "total": len(self._integrations),
        }
        return json.dumps(data, indent=2)


# Global registry
_global_registry: IntegrationRegistry | None = None


def get_marketplace() -> IntegrationRegistry:
    """Get or create global marketplace."""
    global _global_registry
    if _global_registry is None:
        _global_registry = IntegrationRegistry()
        _setup_builtin_integrations(_global_registry)
    return _global_registry


def _setup_builtin_integrations(registry: IntegrationRegistry) -> None:
    """Setup built-in integrations."""

    # LangChain integration
    registry.register(
        Integration(
            name="langchain",
            category=IntegrationCategory.FRAMEWORK,
            version="1.0.0",
            author="AgentWall Team",
            description="LangChain agent integration with AgentWall guards",
            module_path="agentwall.integrations.langchain_guard",
            class_name="LangChainGuard",
            required_packages=["langchain", "langchain-openai"],
            tags=["framework", "langchain"],
        )
    )

    # LangGraph integration
    registry.register(
        Integration(
            name="langgraph",
            category=IntegrationCategory.FRAMEWORK,
            version="1.0.0",
            author="AgentWall Team",
            description="LangGraph workflow integration with AgentWall guards",
            module_path="agentwall.integrations.langgraph_guard",
            class_name="LangGraphGuard",
            required_packages=["langgraph"],
            tags=["framework", "langgraph"],
        )
    )

    # CrewAI integration
    registry.register(
        Integration(
            name="crewai",
            category=IntegrationCategory.FRAMEWORK,
            version="1.0.0",
            author="AgentWall Team",
            description="CrewAI multi-agent integration with governance",
            module_path="agentwall.integrations.crewai_guard",
            class_name="CrewAIGuard",
            required_packages=["crewai"],
            tags=["framework", "crewai"],
        )
    )

    # Policy templates
    registry.register(
        Integration(
            name="standard_security_policies",
            category=IntegrationCategory.POLICY_TEMPLATE,
            version="1.0.0",
            author="AgentWall Team",
            description="Pre-configured security policies for common scenarios",
            documentation_url="https://docs.agentwall.ai/policies/standard",
            tags=["policy", "security"],
        )
    )

    registry.register(
        Integration(
            name="data_protection_policies",
            category=IntegrationCategory.POLICY_TEMPLATE,
            version="1.0.0",
            author="AgentWall Team",
            description="GDPR/HIPAA compliant data protection policies",
            documentation_url="https://docs.agentwall.ai/policies/compliance",
            tags=["policy", "compliance", "gdpr", "hipaa"],
        )
    )

    # Slack alerting
    registry.register(
        Integration(
            name="slack_alerts",
            category=IntegrationCategory.ALERTING,
            version="1.0.0",
            author="AgentWall Team",
            description="Send security alerts to Slack channels",
            module_path="agentwall.observability.slack_integration",
            class_name="SlackAlertHandler",
            required_packages=["slack-sdk"],
            config_schema={
                "slack_webhook_url": "string (required)",
                "alert_channels": "dict of channel names to alert types",
            },
            tags=["alerting", "slack"],
        )
    )

    # PagerDuty alerting
    registry.register(
        Integration(
            name="pagerduty_alerts",
            category=IntegrationCategory.ALERTING,
            version="1.0.0",
            author="AgentWall Team",
            description="Create PagerDuty incidents for critical threats",
            module_path="agentwall.observability.pagerduty_integration",
            class_name="PagerDutyAlertHandler",
            required_packages=["pdpyras"],
            config_schema={
                "pagerduty_api_key": "string (required)",
                "escalation_policy_id": "string (required)",
            },
            tags=["alerting", "pagerduty", "incident-management"],
        )
    )

    # Prometheus metrics
    registry.register(
        Integration(
            name="prometheus_metrics",
            category=IntegrationCategory.OBSERVABILITY,
            version="1.0.0",
            author="AgentWall Team",
            description="Export metrics to Prometheus",
            module_path="agentwall.observability.prometheus_exporter",
            class_name="PrometheusExporter",
            required_packages=["prometheus-client"],
            tags=["observability", "metrics", "prometheus"],
        )
    )

    logger.info(
        "Marketplace initialized with %d built-in integrations",
        len(registry._integrations),
    )


def load_integrations_from_directory(registry: IntegrationRegistry, path: str) -> None:
    """Load integrations from a directory of integration packages."""
    marketplace_dir = Path(path)

    if not marketplace_dir.exists():
        logger.warning("Marketplace directory not found: %s", path)
        return

    for integration_dir in marketplace_dir.iterdir():
        if not integration_dir.is_dir():
            continue

        metadata_file = integration_dir / "integration.json"
        if not metadata_file.exists():
            continue

        try:
            with open(metadata_file) as f:
                metadata = json.load(f)

            integration = Integration(
                name=metadata.get("name", integration_dir.name),
                category=IntegrationCategory(metadata.get("category", "interceptor")),
                version=metadata.get("version", "1.0.0"),
                author=metadata.get("author", "Community"),
                description=metadata.get("description", ""),
                module_path=metadata.get("module_path", ""),
                class_name=metadata.get("class_name", ""),
                config_schema=metadata.get("config_schema", {}),
                required_packages=metadata.get("required_packages", []),
                tags=metadata.get("tags", []),
                documentation_url=metadata.get("documentation_url", ""),
            )

            registry.register(integration)
        except Exception as e:
            logger.error(
                "Failed to load integration from %s: %s",
                integration_dir,
                e,
            )
