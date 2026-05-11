"""Tests for the reliability module."""
import pytest
from agentwall.reliability.loop_detector import LoopDetectorInterceptor
from agentwall.reliability.timeout_guard import TimeoutInterceptor
from agentwall.reliability.budget_guard import BudgetGuardInterceptor, estimate_cost
from agentwall.core.config import ReliabilityConfig
from agentwall.core.context import RunContext
from agentwall.core.interceptor import InterceptorError
from agentwall.core.event_bus import reset_bus


@pytest.fixture(autouse=True)
def fresh_bus():
    reset_bus()
    yield
    reset_bus()


class TestLoopDetector:
    @pytest.mark.asyncio
    async def test_normal_flow_passes(self):
        cfg = ReliabilityConfig(max_iterations=50)
        detector = LoopDetectorInterceptor(cfg)
        ctx = RunContext()
        for i in range(5):
            step_data = {"step": i, "unique_content": f"different_{i}"}
            result = await detector.on_step_start(step_data, ctx)
            assert result is not None
        assert ctx.iteration_count == 5

    @pytest.mark.asyncio
    async def test_max_iterations_enforced(self):
        cfg = ReliabilityConfig(max_iterations=5)
        detector = LoopDetectorInterceptor(cfg)
        ctx = RunContext()
        with pytest.raises(InterceptorError) as exc_info:
            for i in range(10):
                await detector.on_step_start({"step": i}, ctx)
        assert "max_iterations" in str(exc_info.value).lower() or "iteration" in str(exc_info.value).lower()

    @pytest.mark.asyncio
    async def test_iteration_count_increments(self):
        cfg = ReliabilityConfig(max_iterations=100)
        detector = LoopDetectorInterceptor(cfg)
        ctx = RunContext()
        for i in range(3):
            await detector.on_step_start({"unique": i}, ctx)
        assert ctx.iteration_count == 3


class TestTimeoutGuard:
    @pytest.mark.asyncio
    async def test_within_total_timeout_passes(self):
        cfg = ReliabilityConfig(total_timeout_seconds=600)
        guard = TimeoutInterceptor(cfg)
        ctx = RunContext()
        result = await guard.on_step_start({"step": 1}, ctx)
        assert result is not None

    @pytest.mark.asyncio
    async def test_expired_run_is_blocked(self):
        cfg = ReliabilityConfig(total_timeout_seconds=0.001)  # immediate
        guard = TimeoutInterceptor(cfg)
        ctx = RunContext()
        import asyncio
        await asyncio.sleep(0.01)  # exceed timeout
        with pytest.raises(InterceptorError) as exc_info:
            await guard.on_step_start({"step": 1}, ctx)
        assert "timeout" in str(exc_info.value).lower()


class TestBudgetGuard:
    def test_cost_estimation(self):
        cost = estimate_cost(1000, "gpt-4o")
        assert cost > 0

    def test_default_model_cost(self):
        cost = estimate_cost(1000, "unknown-model-xyz")
        assert cost == pytest.approx(0.01, rel=0.01)

    @pytest.mark.asyncio
    async def test_within_budget_passes(self):
        cfg = ReliabilityConfig(max_tokens_per_run=100_000, max_cost_usd=10.0)
        guard = BudgetGuardInterceptor(cfg)
        ctx = RunContext()
        ctx.total_tokens_used = 1000
        ctx.total_cost_usd = 0.01
        result = await guard.before_llm([{"role": "user", "content": "test"}], ctx)
        assert result is not None

    @pytest.mark.asyncio
    async def test_token_budget_exceeded_blocks(self):
        cfg = ReliabilityConfig(max_tokens_per_run=100)
        guard = BudgetGuardInterceptor(cfg)
        ctx = RunContext()
        ctx.total_tokens_used = 200  # over budget
        with pytest.raises(InterceptorError) as exc_info:
            await guard.before_llm([{"role": "user", "content": "test"}], ctx)
        assert "budget" in str(exc_info.value).lower() or "token" in str(exc_info.value).lower()

    @pytest.mark.asyncio
    async def test_cost_budget_exceeded_blocks(self):
        cfg = ReliabilityConfig(max_cost_usd=1.0)
        guard = BudgetGuardInterceptor(cfg)
        ctx = RunContext()
        ctx.total_cost_usd = 5.0  # over budget
        with pytest.raises(InterceptorError) as exc_info:
            await guard.before_llm([], ctx)
        assert "budget" in str(exc_info.value).lower() or "cost" in str(exc_info.value).lower()


# ─── Context Guard ───────────────────────────────────────────────────────────

class TestContextGuard:
    def test_count_chars_in_messages(self):
        from agentwall.reliability.context_guard import _count_chars
        msgs = [
            {"role": "system", "content": "You are helpful."},
            {"role": "user", "content": "Tell me about AI."},
        ]
        total = _count_chars(msgs)
        assert total == len("You are helpful.") + len("Tell me about AI.")

    def test_smart_truncate_preserves_system_messages(self):
        from agentwall.reliability.context_guard import smart_truncate
        msgs = [
            {"role": "system", "content": "You are a helpful AI assistant."},
            {"role": "user", "content": "A" * 500},
            {"role": "assistant", "content": "B" * 500},
        ]
        result = smart_truncate(msgs, max_chars=100)
        roles = [m["role"] for m in result]
        assert "system" in roles

    def test_small_context_not_truncated(self):
        from agentwall.reliability.context_guard import smart_truncate
        msgs = [{"role": "user", "content": "Short message."}]
        result = smart_truncate(msgs, max_chars=10_000)
        assert result == msgs

    @pytest.mark.asyncio
    async def test_interceptor_allows_small_context(self):
        from agentwall.reliability.context_guard import ContextGuardInterceptor
        guard = ContextGuardInterceptor(model="default", auto_truncate=True)
        ctx = RunContext(agent_id="test-agent")
        msgs = [{"role": "user", "content": "Hello"}]
        result = await guard.before_llm(msgs, ctx)
        assert result == msgs

    @pytest.mark.asyncio
    async def test_large_tool_output_emits_event(self):
        from agentwall.reliability.context_guard import ContextGuardInterceptor
        guard = ContextGuardInterceptor(model="default")
        ctx = RunContext(agent_id="test-agent")
        # 200KB of content — above 100K threshold
        large_result = "X" * 200_000
        result = await guard.after_tool("web_search", large_result, ctx)
        # Should return result unchanged (just emits event)
        assert result == large_result


# ─── Deadlock Detector ───────────────────────────────────────────────────────

class TestDeadlockDetector:
    def test_no_deadlock_in_simple_chain(self):
        from agentwall.reliability.deadlock_detector import DeadlockDetector
        detector = DeadlockDetector()
        detector.register_wait("agent-A", waiting_for="tool-X", timeout_seconds=30)
        cycles = detector._find_cycles()
        assert cycles == []

    def test_detects_simple_cycle(self):
        from agentwall.reliability.deadlock_detector import DeadlockDetector
        detector = DeadlockDetector()
        detector.register_wait("agent-A", waiting_for="agent-B", timeout_seconds=30)
        detector.register_wait("agent-B", waiting_for="agent-A", timeout_seconds=30)
        cycles = detector._find_cycles()
        assert len(cycles) > 0
        # Cycle should contain both agents
        cycle_set = set(cycles[0])
        assert "agent-A" in cycle_set
        assert "agent-B" in cycle_set

    def test_detects_three_way_cycle(self):
        from agentwall.reliability.deadlock_detector import DeadlockDetector
        detector = DeadlockDetector()
        detector.register_wait("A", waiting_for="B", timeout_seconds=30)
        detector.register_wait("B", waiting_for="C", timeout_seconds=30)
        detector.register_wait("C", waiting_for="A", timeout_seconds=30)
        cycles = detector._find_cycles()
        assert len(cycles) > 0

    def test_clear_wait_removes_entry(self):
        from agentwall.reliability.deadlock_detector import DeadlockDetector
        detector = DeadlockDetector()
        detector.register_wait("agent-A", waiting_for="agent-B", timeout_seconds=30)
        detector.register_wait("agent-B", waiting_for="agent-A", timeout_seconds=30)
        detector.clear_wait("agent-B")
        cycles = detector._find_cycles()
        assert cycles == []

    @pytest.mark.asyncio
    async def test_timeout_detected(self):
        from agentwall.reliability.deadlock_detector import DeadlockDetector
        detector = DeadlockDetector()
        detector.register_wait("slow-agent", waiting_for="tool-X", timeout_seconds=0.001)
        import asyncio
        await asyncio.sleep(0.01)
        issues = await detector.check()
        timeout_issues = [i for i in issues if i["type"] == "timeout"]
        assert len(timeout_issues) > 0
        assert timeout_issues[0]["waiter"] == "slow-agent"
