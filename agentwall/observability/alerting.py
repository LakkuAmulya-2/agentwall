"""Webhook-based alerting integration (Slack, PagerDuty, custom).

Sends critical security and reliability events to external alerting systems
in real-time via webhooks.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
from typing import Any

import aiohttp

from agentwall.core.event_bus import AgentWallEvent, EventType

logger = logging.getLogger("agentwall.observability.alerting")


class AlertRule:
    """Define when to trigger an alert."""

    def __init__(
        self,
        name: str,
        event_types: list[str],
        severities: list[str] | None = None,
        min_occurrences: int = 1,
        window_seconds: int = 300,
        enabled: bool = True,
    ) -> None:
        """
        Initialize alert rule.

        Args:
            name: Rule name
            event_types: List of EventType values to match
            severities: List of severity levels (critical, warning, info)
            min_occurrences: Trigger if N events in window
            window_seconds: Time window for aggregation
            enabled: Whether rule is active
        """
        self.name = name
        self.event_types = event_types
        self.severities = severities or ["critical", "warning"]
        self.min_occurrences = min_occurrences
        self.window_seconds = window_seconds
        self.enabled = enabled
        self._event_buffer: list[tuple[float, AgentWallEvent]] = []

    def should_alert(self, event: AgentWallEvent) -> bool:
        """Check if event matches rule criteria."""
        if not self.enabled:
            return False
        if event.event_type not in self.event_types:
            return False
        if event.severity not in self.severities:
            return False
        return True

    def add_event(self, event: AgentWallEvent, timestamp: float) -> bool:
        """
        Add event and check if threshold met.

        Returns True if min_occurrences threshold reached.
        """
        import time

        now = time.time()

        # Remove old events outside window
        self._event_buffer = [
            (ts, evt)
            for ts, evt in self._event_buffer
            if now - ts <= self.window_seconds
        ]

        # Add new event
        self._event_buffer.append((timestamp, event))

        # Check threshold
        return len(self._event_buffer) >= self.min_occurrences


class AlertHandler:
    """Sends alerts to external systems via webhooks."""

    def __init__(self, webhook_url: str | None = None) -> None:
        """
        Initialize alert handler.

        Args:
            webhook_url: Webhook endpoint (Slack, PagerDuty, or custom)
        """
        self.webhook_url = webhook_url or os.getenv("AGENTWALL_ALERT_WEBHOOK_URL")
        self._session: aiohttp.ClientSession | None = None
        self._rules: dict[str, AlertRule] = {}

        if not self.webhook_url:
            logger.warning("No alert webhook URL configured")

    def add_rule(self, rule: AlertRule) -> "AlertHandler":
        """Add alert rule."""
        self._rules[rule.name] = rule
        return self

    async def _send_webhook(self, payload: dict[str, Any]) -> bool:
        """Send payload to webhook URL."""
        if not self.webhook_url:
            return False

        try:
            if self._session is None:
                self._session = aiohttp.ClientSession()

            async with self._session.post(
                self.webhook_url,
                json=payload,
                timeout=aiohttp.ClientTimeout(total=5),
            ) as resp:
                if resp.status == 200:
                    logger.debug("Alert sent successfully")
                    return True
                else:
                    logger.warning(
                        "Webhook returned %d: %s", resp.status, await resp.text()
                    )
                    return False

        except asyncio.TimeoutError:
            logger.error("Webhook request timed out")
            return False
        except Exception as e:
            logger.error("Webhook send failed: %s", e)
            return False

    async def handle(self, event: AgentWallEvent) -> None:
        """
        Handle event and trigger alerts if needed.

        Args:
            event: AgentWallEvent to process
        """
        import time

        if not self.webhook_url:
            return

        now = time.time()

        # Check against rules
        for rule in self._rules.values():
            if rule.should_alert(event) and rule.add_event(event, now):
                # Format alert for webhook
                alert_payload = self._format_alert(event, rule)

                # Send asynchronously without blocking
                asyncio.create_task(self._send_webhook(alert_payload))

    def _format_alert(self, event: AgentWallEvent, rule: AlertRule) -> dict[str, Any]:
        """Format event as alert for webhook."""
        severity_emoji = {
            "critical": "🚨",
            "warning": "⚠️",
            "info": "ℹ️",
        }

        emoji = severity_emoji.get(event.severity, "📢")

        # Generic webhook format (works with Slack, custom endpoints)
        return {
            "text": f"{emoji} **{rule.name}** triggered by {event.event_type}",
            "attachments": [
                {
                    "color": (
                        "danger"
                        if event.severity == "critical"
                        else "warning" if event.severity == "warning" else "good"
                    ),
                    "title": f"{event.event_type} ({event.severity.upper()})",
                    "fields": [
                        {"title": "Agent ID", "value": event.agent_id, "short": True},
                        {"title": "Run ID", "value": event.run_id[:8], "short": True},
                        {"title": "Rule", "value": rule.name, "short": True},
                        {
                            "title": "Timestamp",
                            "value": event.timestamp,
                            "short": True,
                        },
                        {
                            "title": "Details",
                            "value": json.dumps(event.payload, default=str)[:500],
                            "short": False,
                        },
                    ],
                }
            ],
        }

    async def close(self) -> None:
        """Close session."""
        if self._session:
            await self._session.close()

    def __del__(self) -> None:
        """Cleanup."""
        if self._session:
            try:
                asyncio.run(self.close())
            except Exception:
                pass


def setup_default_alerts(handler: AlertHandler) -> None:
    """Setup common alert rules."""

    handler.add_rule(
        AlertRule(
            name="critical_security_threat",
            event_types=[
                EventType.SECURITY_ALERT,
                EventType.POLICY_VIOLATION,
                EventType.THREAT_DETECTED,
            ],
            severities=["critical"],
            min_occurrences=1,  # Alert immediately
        )
    )

    handler.add_rule(
        AlertRule(
            name="high_threat_rate",
            event_types=[EventType.SECURITY_ALERT],
            severities=["critical", "warning"],
            min_occurrences=5,  # Alert if 5+ threats in 5 minutes
            window_seconds=300,
        )
    )

    handler.add_rule(
        AlertRule(
            name="rate_limit_exceeded",
            event_types=[EventType.RATE_LIMITED],
            severities=["critical", "warning"],
            min_occurrences=3,
            window_seconds=60,
        )
    )

    handler.add_rule(
        AlertRule(
            name="audit_log_failure",
            event_types=[EventType.AUDIT_FAILURE],
            severities=["critical"],
            min_occurrences=1,
        )
    )

    logger.info("Default alert rules configured")
