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

        # ── priority=5: Zero-Trust Gateway (first in chain) ──────────────────
        if cfg.trust.enable_zero_trust:
            from agentwall.trust.zero_trust import ZeroTrustGateway, ZeroTrustPolicy
            zt_policy = ZeroTrustPolicy(
                require_agent_id=cfg.trust.require_agent_id,
                require_role=cfg.trust.require_valid_role,
            )
            self._chain.add(ZeroTrustGateway(zt_policy))

        # ── priority=8: Secret scanner ────────────────────────────────────────
        if cfg.safety.enable_secret_scanner:
            from agentwall.safety.secret_scanner import SecretScannerInterceptor
            self._chain.add(SecretScannerInterceptor(block_on_secret=cfg.safety.secret_scanner_block))

        # ── priority=10: Prompt injection ─────────────────────────────────────
        if cfg.security.enable_prompt_injection_detection or cfg.security.enable_pii_detection:
            from agentwall.security.prompt_injection import PromptInjectionInterceptor
            self._chain.add(PromptInjectionInterceptor(cfg.security))

        # ── priority=11: PII detection ────────────────────────────────────────
        if cfg.security.enable_pii_detection:
            from agentwall.security.pii_detector import PIIInterceptor
            self._chain.add(PIIInterceptor(cfg.security))

        # ── priority=12: Content moderation ──────────────────────────────────
        if cfg.safety.enable_content_moderation:
            from agentwall.safety.content_moderator import ContentModeratorInterceptor, ContentCategory
            # When block=True, block all harmful categories; otherwise only log
            blocked = [ContentCategory.TOXIC, ContentCategory.HARMFUL,
                       ContentCategory.DANGEROUS, ContentCategory.ADULT] if cfg.safety.content_mod_block else []
            self._chain.add(ContentModeratorInterceptor(blocked_categories=blocked or None))

        # ── priority=15: Tool validation ──────────────────────────────────────
        if cfg.security.enable_tool_validation:
            from agentwall.security.tool_validator import ToolValidatorInterceptor
            self._chain.add(ToolValidatorInterceptor(cfg.security))

        # ── priority=22: Human-in-the-loop ────────────────────────────────────
        if cfg.safety.enable_hitl:
            from agentwall.safety.human_in_loop import HumanInTheLoop
            self._chain.add(HumanInTheLoop(high_risk_only=cfg.safety.hitl_high_risk_only))

        # ── priority=25: Loop detection ───────────────────────────────────────
        if cfg.reliability.enable_loop_detection:
            from agentwall.reliability.loop_detector import LoopDetectorInterceptor
            self._chain.add(LoopDetectorInterceptor(cfg.reliability))

        # ── priority=26: Timeout ──────────────────────────────────────────────
        if cfg.reliability.enable_timeout:
            from agentwall.reliability.timeout_guard import TimeoutInterceptor
            self._chain.add(TimeoutInterceptor(cfg.reliability))

        # ── priority=27: Context window guard ────────────────────────────────
        from agentwall.reliability.context_guard import ContextGuardInterceptor
        self._chain.add(ContextGuardInterceptor())

        # ── priority=30: Budget guard ─────────────────────────────────────────
        if cfg.reliability.enable_budget_guard:
            from agentwall.reliability.budget_guard import BudgetGuardInterceptor
            self._chain.add(BudgetGuardInterceptor(cfg.reliability))

        # ── priority=40: Policy engine ────────────────────────────────────────
        if cfg.governance.policy_file or cfg.governance.enable_rate_limiting:
            from agentwall.governance.policy_engine import PolicyEngineInterceptor
            self._chain.add(PolicyEngineInterceptor(cfg.governance))

        # ── priority=55: Output validator ─────────────────────────────────────
        if cfg.safety.enable_output_validation:
            from agentwall.safety.output_validator import OutputValidatorInterceptor, OutputPolicy
            policy = OutputPolicy(
                max_length=cfg.safety.output_max_length,
                min_length=cfg.safety.output_min_length,
            )
            self._chain.add(OutputValidatorInterceptor(policy))

        # ── priority=57: Hallucination detector ──────────────────────────────
        if cfg.safety.enable_hallucination_detection:
            from agentwall.safety.hallucination_detector import HallucinationDetectorInterceptor
            self._chain.add(HallucinationDetectorInterceptor(
                warn_threshold=cfg.safety.hallucination_warn_threshold,
                block_threshold=cfg.safety.hallucination_block_threshold,
            ))

        # ── priority=58: Constitutional guard ────────────────────────────────
        if cfg.safety.enable_constitutional_guard:
            from agentwall.safety.constitutional_guard import ConstitutionalGuard, BUILTIN_PRINCIPLES
            principles = [p for p in BUILTIN_PRINCIPLES if p.name in cfg.safety.constitutional_principles]
            self._chain.add(ConstitutionalGuard(principles=principles))

        # ── priority=90: Tracing ──────────────────────────────────────────────
        if cfg.observability.enable_tracing or cfg.observability.enable_audit_log:
            from agentwall.observability.tracer import TracingInterceptor
            self._chain.add(TracingInterceptor(cfg.observability))

        # ── priority=95: Behavior drift ───────────────────────────────────────
        if cfg.safety.enable_behavior_drift:
            from agentwall.safety.behavior_drift import BehaviorDriftInterceptor, BehaviorDriftDetector
            detector = BehaviorDriftDetector(
                drift_threshold=cfg.safety.behavior_drift_threshold,
                state_path=cfg.safety.behavior_snapshots_dir + "/drift_state.json",
            )
            self._chain.add(BehaviorDriftInterceptor(detector=detector))

        # ── priority=99: Output watermark (last) ─────────────────────────────
        from agentwall.observability.watermark import OutputWatermarkInterceptor
        self._chain.add(OutputWatermarkInterceptor())

    def _setup_handlers(self) -> None:
        if self.config.observability.enable_audit_log:
            from agentwall.observability.audit_log import AuditLogHandler
            handler = AuditLogHandler(self.config.observability.audit_log_path)
            self._bus.subscribe_all(handler.handle)

        if self.config.observability.enable_metrics:
            from agentwall.observability.metrics import MetricsHandler
            handler = MetricsHandler()
            self._bus.subscribe_all(handler.handle)

        if self.config.trust.enable_trust_scoring:
            from agentwall.trust.trust_score import TrustScoreManager
            self._trust_manager = TrustScoreManager(self.config.trust.trust_scores_file)
            # Update trust score at the end of each agent run
            from agentwall.core.event_bus import EventType

            # Create a lightweight proxy ctx for record_run
            class _RunSummary:
                def __init__(self, threats: list, policy_violations: int):
                    self.threats = threats
                    self.policy_violations = policy_violations

            async def _update_trust(event):
                if event.agent_id:
                    threats_count = event.payload.get("threats", 0)
                    is_violation = event.severity == "critical"
                    proxy = _RunSummary(
                        threats=[{"type": "threat"}] * (threats_count if isinstance(threats_count, int) else 0),
                        policy_violations=1 if is_violation else 0,
                    )
                    self._trust_manager.record_run(event.agent_id, proxy)

            self._bus.subscribe(EventType.AGENT_END, _update_trust)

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
