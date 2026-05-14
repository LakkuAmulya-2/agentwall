"""AgentWall — the main entry point. Wire everything together here."""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

from agentwall.core.config import AgentWallConfig
from agentwall.core.context import RunContext, reset_current_context, set_current_context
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
        self._dashboard_server: Any | None = None
        self._active_runs: dict[str, RunContext] = {}
        self._compliance_checker: Any | None = None
        self._tool_rate_limiter: Any | None = None
        self._audit_query_engine: Any | None = None
        self._audit_handler: Any | None = None
        self._coordinator: Any | None = None

        self._setup_interceptors()
        self._trust_manager = None
        if self.config.trust.enable_trust_scoring:
            from agentwall.trust.trust_score import TrustScoreManager
            self._trust_manager = TrustScoreManager(self.config.trust.trust_scores_file)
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
        """Graceful shutdown: drain event bus, flush audit logs, cleanup."""
        if self._dashboard_server:
            await self._dashboard_server.shutdown()

        # Drain event bus and flush audit logs before stopping
        if self._audit_handler:
            await self._audit_handler.aclose()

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
        agent_token: str | None = None,
    ) -> AsyncIterator[RunContext]:
        ctx = RunContext(
            agent_id=agent_id or self.config.agent_id or "default",
            agent_role=agent_role or self.config.governance.default_agent_role,
        )

        # Generate or verify JWT token for agent identity
        if agent_token:
            from agentwall.security.agent_identity_tokens import AgentIdentity
            identity = AgentIdentity.verify(agent_token)
            if identity:
                ctx.agent_token = agent_token
                ctx.agent_identity = {
                    "agent_id": identity.agent_id,
                    "agent_role": identity.agent_role,
                    "permissions": identity.permissions,
                    "iat": identity.issued_at,
                    "exp": identity.expires_at,
                }
                ctx.agent_permissions = identity.permissions or []
            else:
                logger.warning("Invalid or expired agent token for %s", ctx.agent_id)
        else:
            from agentwall.security.agent_identity_tokens import AgentIdentity
            identity = AgentIdentity.create(
                agent_id=ctx.agent_id,
                agent_role=ctx.agent_role,
                permissions=list(self.config.governance.default_agent_permissions),
            )
            ctx.agent_token = identity.token
            ctx.agent_identity = {
                "agent_id": identity.agent_id,
                "agent_role": identity.agent_role,
                "permissions": identity.permissions,
                "iat": identity.issued_at,
                "exp": identity.expires_at,
            }
            ctx.agent_permissions = identity.permissions or []

        token = set_current_context(ctx)

        self._active_runs[ctx.run_id] = ctx
        await self._bus.publish(AgentWallEvent(
            event_type=EventType.AGENT_START,
            agent_id=ctx.agent_id,
            run_id=ctx.run_id,
            payload={"role": ctx.agent_role, "token_id": ctx.agent_token[:16] if ctx.agent_token else None},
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
            if self._compliance_checker is not None:
                try:
                    report = self._compliance_checker.get_report(ctx)
                    if report["total_violations"] > 0:
                        await self._bus.publish(AgentWallEvent(
                            event_type=EventType.COMPLIANCE_FLAG,
                            agent_id=ctx.agent_id,
                            run_id=ctx.run_id,
                            severity="warning",
                            payload={
                                "report_id": report["report_id"],
                                "summary": {
                                    "overall_score": report["overall_score"],
                                    "total_violations": report["total_violations"],
                                    "critical": report["critical_violations"],
                                },
                                "standards": report["standards_checked"],
                            },
                        ))
                except Exception as exc:
                    # Compliance failure is a critical signal: emit so audit
                    # log + dashboard see it. Suppressing it (the previous
                    # behaviour) silently hides violations in production.
                    logger.error(
                        "Compliance report generation failed for run %s: %s",
                        ctx.run_id, exc,
                    )
                    try:
                        await self._bus.publish(AgentWallEvent(
                            event_type=EventType.COMPLIANCE_FLAG,
                            agent_id=ctx.agent_id,
                            run_id=ctx.run_id,
                            severity="critical",
                            payload={"error": str(exc), "stage": "report_generation"},
                        ))
                    except Exception:  # noqa: BLE001 — never let audit publish kill the run
                        pass
                finally:
                    self._compliance_checker.clear_run(ctx.run_id)

            self._active_runs.pop(ctx.run_id, None)
            if self._trust_manager is not None:
                try:
                    self._trust_manager.record_run(ctx.agent_id, ctx)
                except Exception as exc:
                    logger.warning("Trust score update failed for %s: %s", ctx.agent_id, exc)
            if token is not None:
                reset_current_context(token)

    # ------------------------------------------------------------------
    # Interceptor / module access
    # ------------------------------------------------------------------

    @property
    def chain(self) -> InterceptorChain:
        return self._chain

    @property
    def bus(self) -> "EventBus":
        return self._bus

    @property
    def trust_manager(self) -> Any:
        return getattr(self, '_trust_manager', None)

    @property
    def coordinator(self) -> Any:
        return self._coordinator

    def add_interceptor(self, interceptor: Interceptor) -> "AgentWall":
        self._chain.add(interceptor)
        return self

    def kill_run(self, run_id: str, reason: str | None = None) -> bool:
        ctx = self._active_runs.get(run_id)
        if ctx is None:
            return False
        # Use the synchronous variant: ``kill_run`` is itself sync and is
        # called from both async (dashboard) and sync (CLI/signal) paths.
        # ``request_kill`` is a coroutine and silently dropped if not awaited.
        ctx.request_kill_sync(reason or "manual kill")
        return True

    def get_active_runs(self) -> list[dict[str, str | bool | None]]:
        return [
            {
                "agent_id": ctx.agent_id,
                "run_id": ctx.run_id,
                "role": ctx.agent_role,
                "tainted": ctx.tainted,
                "killed": ctx.killed,
                "kill_reason": ctx.kill_reason,
                "started_at": ctx.start_time.isoformat(),
            }
            for ctx in self._active_runs.values()
        ]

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
        if self._compliance_checker is not None and result is not None:
            try:
                await self._compliance_checker.scan(str(result), ctx, source=tool_name)
            except Exception as exc:
                logger.warning("Compliance scan failed for tool result %s: %s", tool_name, exc)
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

        # ── priority=6: Kill switch — stop an active run immediately
        if cfg.reliability.enable_kill_switch:
            from agentwall.reliability.kill_switch import KillSwitchInterceptor
            self._chain.add(KillSwitchInterceptor())

        # ── priority=7: Taint tracking — sensitive file reads block outbound exfiltration
        if cfg.security.enable_taint_tracking:
            from agentwall.security.taint_guard import TaintGuard
            self._chain.add(TaintGuard())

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

        # ── priority=13: AI Worm detector ─────────────────────────────────────
        from agentwall.security.ai_worm_detector import AIWormDetector
        self._chain.add(AIWormDetector())

        # ── priority=14: Network egress guard (SSRF) ──────────────────────────
        from agentwall.security.network_egress_guard import NetworkEgressGuard
        self._chain.add(NetworkEgressGuard())

        # ── priority=16: RAG Guard ────────────────────────────────────────────
        from agentwall.security.rag_guard import RAGGuard
        self._chain.add(RAGGuard())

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
            self._chain.add(HumanInTheLoop(
                high_risk_only=cfg.safety.hitl_high_risk_only,
                use_external_approval=cfg.safety.enable_hitl_browser,
            ))
        # ── priority=24: Tool rate limiting ──────────────────────────────────
        from agentwall.reliability.tool_rate_limiter import ToolRateLimiter
        self._tool_rate_limiter = ToolRateLimiter(
            max_tools_per_minute_per_agent=cfg.governance.rate_limit_rpm,
            max_tools_per_minute_global=cfg.governance.rate_limit_rpm * 10,
            max_same_tool_per_minute=cfg.governance.rate_limit_rpm // 2,
        )
        self._chain.add(self._tool_rate_limiter)

        # ── priority=60: Reasoning tracer ──────────────────────────────────────
        if cfg.observability.enable_tracing:
            from agentwall.explainability.reasoning_tracer import ReasoningTracer
            self._chain.add(ReasoningTracer())

        # ── priority=25: Loop learner ──────────────────────────────────────────
        if cfg.reliability.enable_loop_detection:
            from agentwall.learning.loop_learner import LoopLearner
            self._chain.add(LoopLearner())

        # ── priority=45: Multi-agent coordinator ──────────────────────────────
        from agentwall.coordination.multi_agent import MultiAgentCoordinator
        self._coordinator = MultiAgentCoordinator()
        self._chain.add(self._coordinator)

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
        if cfg.observability.enable_watermark:
            from agentwall.observability.watermark import OutputWatermarkInterceptor
            self._chain.add(OutputWatermarkInterceptor())

        # NOTE: Reasoning tracer, LoopLearner, and MultiAgentCoordinator are
        # already registered above at their correct priorities.
        # No duplicate registration here.

        # ── MCP Security Guard (if enabled) ──────────────────────────────────
        if cfg.security.enable_mcp_guard:
            from agentwall.security.mcp_guard import MCPSecurityGuard
            self._chain.add(MCPSecurityGuard())

        # ── A2A Security Guard (if enabled) ──────────────────────────────────
        if cfg.security.enable_a2a_guard:
            from agentwall.security.a2a_guard import A2ASecurityGuard
            self._chain.add(A2ASecurityGuard())

        # ── Excessive Agency Guard ────────────────────────────────────────────
        from agentwall.safety.excessive_agency import ExcessiveAgencyGuard
        self._chain.add(ExcessiveAgencyGuard(
            blocked_tools=cfg.security.blocked_tools,
        ))

        # ── Backpressure Guard ────────────────────────────────────────────────
        from agentwall.reliability.backpressure import BackpressureGuard
        self._chain.add(BackpressureGuard())

    def _setup_handlers(self) -> None:
        if self.config.observability.enable_audit_log:
            from agentwall.observability.audit_log import AuditLogHandler
            self._audit_handler = AuditLogHandler(self.config.observability.audit_log_path)
            self._bus.subscribe_all(self._audit_handler.handle)
            # Mark audit handler as critical for compliance
            self._bus.mark_critical(self._audit_handler.handle)

        if self.config.observability.enable_metrics:
            from agentwall.observability.metrics import MetricsHandler
            metrics_handler = MetricsHandler()
            self._bus.subscribe_all(metrics_handler.handle)

        if self.config.governance.enable_compliance_reports:
            from agentwall.governance.compliance import ComplianceChecker
            self._compliance_checker = ComplianceChecker(standards=self.config.governance.compliance_standards)


    async def _start_dashboard(self) -> None:
        try:
            from agentwall.dashboard.server import DashboardServer
            self._dashboard_server = DashboardServer(self.config.dashboard, self._bus, wall=self)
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
