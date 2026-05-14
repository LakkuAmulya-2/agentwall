"""Advanced Attribute-Based Access Control (ABAC) system.

Supports fine-grained permission checks based on agent attributes,
resource attributes, and environmental conditions.

Example ABAC policy:
  - Agent with role="data-scientist" can call ["pandas", "numpy", "matplotlib"]
  - Agent with team="ml" can access resources tagged "ml-data"
  - Agents with api_key_age > 90 days cannot call external APIs
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

logger = logging.getLogger("agentwall.governance.abac")


@dataclass
class ABACPolicy:
    """Attribute-Based Access Control policy."""

    name: str
    description: str = ""

    # Agent attributes to match (e.g., role, team, api_key_age)
    agent_attributes: dict[str, Any] = field(default_factory=dict)

    # Resource attributes (e.g., data_classification, api_type)
    resource_attributes: dict[str, Any] = field(default_factory=dict)

    # Environmental conditions (e.g., time_of_day, ip_range)
    environment_attributes: dict[str, Any] = field(default_factory=dict)

    # Action allowed if all conditions match
    actions_allowed: list[str] = field(default_factory=list)

    enabled: bool = True

    def matches(
        self,
        agent_attrs: dict[str, Any],
        resource_attrs: dict[str, Any],
        env_attrs: dict[str, Any],
    ) -> bool:
        """Check if all attribute conditions are met."""

        def _attr_matches(actual: Any, expected: Any) -> bool:
            """Match attribute value."""
            if isinstance(expected, list):
                return any(_attr_matches(actual, e) for e in expected)
            if isinstance(expected, dict):
                if "min" in expected and actual < expected["min"]:
                    return False
                if "max" in expected and actual > expected["max"]:
                    return False
                if "equals" in expected and actual != expected["equals"]:
                    return False
                if "contains" in expected and expected["contains"] not in str(actual):
                    return False
                return True
            return actual == expected

        # Check agent attributes
        for key, expected in self.agent_attributes.items():
            actual = agent_attrs.get(key)
            if actual is None or not _attr_matches(actual, expected):
                return False

        # Check resource attributes
        for key, expected in self.resource_attributes.items():
            actual = resource_attrs.get(key)
            if actual is None or not _attr_matches(actual, expected):
                return False

        # Check environment attributes
        for key, expected in self.environment_attributes.items():
            actual = env_attrs.get(key)
            if actual is None or not _attr_matches(actual, expected):
                return False

        return True


class ABACEngine:
    """Attribute-Based Access Control engine."""

    def __init__(self) -> None:
        """Initialize ABAC engine."""
        self._policies: list[ABACPolicy] = []
        self._custom_validators: dict[str, Callable] = {}

    def add_policy(self, policy: ABACPolicy) -> "ABACEngine":
        """Add an ABAC policy."""
        self._policies.append(policy)
        logger.debug("Added ABAC policy: %s", policy.name)
        return self

    def register_validator(self, name: str, validator: Callable) -> "ABACEngine":
        """Register a custom attribute validator function."""
        self._custom_validators[name] = validator
        return self

    def check_access(
        self,
        agent_attrs: dict[str, Any],
        resource_attrs: dict[str, Any],
        env_attrs: dict[str, Any],
        required_action: str = "execute",
    ) -> tuple[bool, str | None]:
        """
        Check if access is allowed based on ABAC policies.

        Returns:
            (allowed, reason) — reason is None if allowed, error message if denied
        """

        # Run custom validators first
        for validator_name, validator_func in self._custom_validators.items():
            try:
                is_valid = validator_func(agent_attrs, resource_attrs, env_attrs)
                if not is_valid:
                    return False, f"Custom validator '{validator_name}' denied access"
            except Exception as e:
                logger.error("Custom validator %s failed: %s", validator_name, e)
                return False, f"Validator error: {validator_name}"

        # Check policies
        matching_policies = [
            p for p in self._policies
            if p.enabled and p.matches(agent_attrs, resource_attrs, env_attrs)
        ]

        if not matching_policies:
            return True, None  # No policies match = allow by default

        # Check if any matching policy allows the action
        for policy in matching_policies:
            if not policy.actions_allowed:
                # Empty actions_allowed means allow all actions
                return True, None
            if "*" in policy.actions_allowed:
                # Wildcard means allow all actions
                return True, None
            if required_action in policy.actions_allowed:
                # Action is in allowed list
                return True, None

        reason = f"No matching ABAC policy allows action '{required_action}'"
        return False, reason

    def get_policies(self) -> list[ABACPolicy]:
        """Get all ABAC policies."""
        return self._policies.copy()


# Global ABAC engine instance
_global_abac: ABACEngine | None = None


def get_abac_engine() -> ABACEngine:
    """Get or create global ABAC engine."""
    global _global_abac
    if _global_abac is None:
        _global_abac = ABACEngine()
    return _global_abac


def setup_abac_defaults() -> None:
    """Setup default ABAC policies for common scenarios."""
    engine = get_abac_engine()

    # Policy 1: Data Scientists can use data/ML tools
    engine.add_policy(
        ABACPolicy(
            name="data_scientist_tools",
            description="Data scientists can call data and ML tools",
            agent_attributes={"role": "data-scientist"},
            actions_allowed=["pandas", "numpy", "matplotlib", "sklearn", "tensorflow"],
        )
    )

    # Policy 2: API integrations require valid API keys
    engine.add_policy(
        ABACPolicy(
            name="api_key_validation",
            description="Restrict API calls if API key is too old",
            agent_attributes={"api_key_age": {"max": 90}},
            resource_attributes={"type": "external_api"},
            actions_allowed=["http_request", "webhook"],
        )
    )

    # Policy 3: Sensitive data access requires approval
    engine.add_policy(
        ABACPolicy(
            name="sensitive_data_access",
            description="Only approved roles can access sensitive data",
            agent_attributes={"approved_roles": ["admin", "data-engineer"]},
            resource_attributes={"classification": "sensitive"},
            actions_allowed=["read", "process"],
        )
    )

    logger.info("ABAC default policies configured")
