"""AgentWall — the main entry point. Wire everything together here."""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

from agentwall.core.config import AgentWallConfig
from agentwall.core.context import RunContext, set_current_context
from agentwall.core.event_bus import EventBus, EventType, AgentWallEvent, get_bus
from agentwall.core.interceptor import InterceptorChain, Interceptor

logger = logging.getLogger("agentwall")


class AgentWall:
    """
    Central orchestrator. Instantiate once per application, then use
    .guard() context manager around each agent run.

    Example::

        wall = AgentWall(config)
        await wall.start()

        async with wall.guard(agent_id="my-agent") as ctx:
            result = await my_langchain_agent.invoke({"input": query})
    """

    def __init__(self, config: AgentWallConfig | None = None) -> None:
        self.config = config or AgentWallConfig.from_env()
        self._chain = InterceptorChain()
        self._bus = get_bus()
        self._started = False
        self._dashboard_server = None

        self._setup_interceptors()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def start(self) -> None:
        if self._started:
            return
        await self._bus.start()
        self._setup_handlers()
        if self.config.dashboard.enabled:
            await self._start_dashboard()
        self._started = True
        logger.info("AgentWall started | env=%s", self.config.environment)

    async def stop(self) -> None:
        if self._dashboard_server:
            await self._dashboard_server.shutdown()
        await self._bus.stop()
        self._started = False
        logger.info("AgentWall stopped")

    async def __aenter__(self) -> "AgentWall":
        await self.start()
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.stop()

    # ------------------------------------------------------------------
    # Guard context manager — wraps a single agent run
    # ------------------------------------------------------------------

    @asynccontextmanager
    async def guard(
        self,
        agent_id: str | None = None,
        agent_role: str | None = None,
    ) -> AsyncIterator[RunContext]:
        ctx = RunContext(
            agent_id=agent_id or self.config.agent_id or "default",
            agent_role=agent_role or self.config.governance.default_agent_role,
        )
        token = set_current_context(ctx)

        await self._bus.publish(AgentWallEvent(
            event_type=EventType.AGENT_START,
            agent_id=ctx.agent_id,
            run_id=ctx.run_id,
            payload={"role": ctx.agent_role},
        ))

        try:
            yield ctx
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.AGENT_END,
                agent_id=ctx.agent_id,
                run_id=ctx.run_id,
                severity="info",
                payload={
                    "elapsed_s": ctx.elapsed_seconds(),
                    "total_tokens": ctx.total_tokens_used,
                    "total_cost_usd": ctx.total_cost_usd,
                    "iterations": ctx.iteration_count,
                    "threats": len(ctx.threats),
                },
            ))
        except Exception as exc:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.AGENT_END,
                agent_id=ctx.agent_id,
                run_id=ctx.run_id,
                severity="critical",
                payload={"error": str(exc), "elapsed_s": ctx.elapsed_seconds()},
            ))
            raise
        finally:
            from contextvars import copy_context  # noqa: F401 — token reset handled by GC

    # ------------------------------------------------------------------
    # Interceptor / module access
    # ------------------------------------------------------------------

    @property
    def chain(self) -> InterceptorChain:
        return self._chain

    @property
    def bus(self) -> EventBus:
        return self._bus

    def add_interceptor(self, interceptor: Interceptor) -> "AgentWall":
        self._chain.add(interceptor)
        return self

    # ------------------------------------------------------------------
    # Convenience wrappers for manual use (no decorators needed)
    # ------------------------------------------------------------------

    async def check_messages(self, messages: list[dict], ctx: RunContext | None = None) -> list[dict]:
        from agentwall.core.context import get_current_context
        ctx = ctx or get_current_context() or RunContext()
        return await self._chain.run_before_llm(messages, ctx)

    async def check_tool_call(self, tool_name: str, args: dict, ctx: RunContext | None = None) -> dict:
        from agentwall.core.context import get_current_context
        ctx = ctx or get_current_context() or RunContext()
        return await self._chain.run_before_tool(tool_name, args, ctx)

    async def audit_tool_result(self, tool_name: str, result: Any, ctx: RunContext | None = None) -> Any:
        from agentwall.core.context import get_current_context
        ctx = ctx or get_current_context() or RunContext()
        return await self._chain.run_after_tool(tool_name, result, ctx)

    # ------------------------------------------------------------------
    # Internal setup
    # ------------------------------------------------------------------

    def _setup_interceptors(self) -> None:
        cfg = self.config

        if cfg.security.enable_prompt_injection_detection or cfg.security.enable_pii_detection:
            from agentwall.security.prompt_injection import PromptInjectionInterceptor
            self._chain.add(PromptInjectionInterceptor(cfg.security))

        if cfg.security.enable_pii_detection:
            from agentwall.security.pii_detector import PIIInterceptor
            self._chain.add(PIIInterceptor(cfg.security))

        if cfg.security.enable_tool_validation:
            from agentwall.security.tool_validator import ToolValidatorInterceptor
            self._chain.add(ToolValidatorInterceptor(cfg.security))

        if cfg.reliability.enable_loop_detection:
            from agentwall.reliability.loop_detector import LoopDetectorInterceptor
            self._chain.add(LoopDetectorInterceptor(cfg.reliability))

        if cfg.reliability.enable_timeout:
            from agentwall.reliability.timeout_guard import TimeoutInterceptor
            self._chain.add(TimeoutInterceptor(cfg.reliability))

        if cfg.reliability.enable_budget_guard:
            from agentwall.reliability.budget_guard import BudgetGuardInterceptor
            self._chain.add(BudgetGuardInterceptor(cfg.reliability))

        if cfg.governance.policy_file or cfg.governance.enable_rate_limiting:
            from agentwall.governance.policy_engine import PolicyEngineInterceptor
            self._chain.add(PolicyEngineInterceptor(cfg.governance))

        if cfg.observability.enable_tracing or cfg.observability.enable_audit_log:
            from agentwall.observability.tracer import TracingInterceptor
            self._chain.add(TracingInterceptor(cfg.observability))

    def _setup_handlers(self) -> None:
        if self.config.observability.enable_audit_log:
            from agentwall.observability.audit_log import AuditLogHandler
            handler = AuditLogHandler(self.config.observability.audit_log_path)
            self._bus.subscribe_all(handler.handle)

        if self.config.observability.enable_metrics:
            from agentwall.observability.metrics import MetricsHandler
            handler = MetricsHandler()
            self._bus.subscribe_all(handler.handle)

    async def _start_dashboard(self) -> None:
        try:
            from agentwall.dashboard.server import DashboardServer
            self._dashboard_server = DashboardServer(self.config.dashboard, self._bus)
            await self._dashboard_server.start()
            logger.info(
                "AgentWall dashboard → http://%s:%s",
                self.config.dashboard.host,
                self.config.dashboard.port,
            )
        except ImportError:
            logger.warning("Dashboard deps not installed. Run: pip install agentwall[dashboard]")
        except Exception as e:
            logger.warning("Dashboard failed to start: %s", e)
