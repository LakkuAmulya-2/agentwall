"""
AgentWall — The Security, Observability & Governance Wall for Agentic AI

Quick start::

    from agentwall import AgentWall, AgentWallConfig

    wall = AgentWall()
    await wall.start()

    async with wall.guard(agent_id="my-agent") as ctx:
        result = await my_agent.invoke({"input": "..."})
"""
from agentwall.core.wall import AgentWall
from agentwall.core.config import (
    AgentWallConfig,
    SecurityConfig,
    ReliabilityConfig,
    ObservabilityConfig,
    GovernanceConfig,
    SafetyConfig,
    TrustConfig,
    DashboardConfig,
)
from agentwall.core.context import RunContext, get_current_context
from agentwall.core.event_bus import EventType, AgentWallEvent, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

__version__ = "1.1.0"
__author__ = "AgentWall Contributors"
__license__ = "Apache-2.0"

__all__ = [
    # Core
    "AgentWall",
    "AgentWallConfig",
    "SecurityConfig",
    "ReliabilityConfig",
    "ObservabilityConfig",
    "GovernanceConfig",
    "SafetyConfig",
    "TrustConfig",
    "DashboardConfig",
    "RunContext",
    "get_current_context",
    "EventType",
    "AgentWallEvent",
    "get_bus",
    "Interceptor",
    "InterceptorError",
]
