"""Tests for new explainability, learning, and coordination modules."""
import pytest
from agentwall.core.context import RunContext
from agentwall.core.event_bus import reset_bus
from agentwall.explainability.reasoning_tracer import ReasoningTracer
from agentwall.learning.loop_learner import LoopLearner
from agentwall.coordination.multi_agent import MultiAgentCoordinator


@pytest.fixture(autouse=True)
def reset_state():
    reset_bus()
    import agentwall.learning.loop_learner as ll
    ll._store = None
    ll._scorers.clear()
    yield
    reset_bus()
    ll._store = None
    ll._scorers.clear()


@pytest.mark.asyncio
async def test_reasoning_tracer_logs_steps():
    tracer = ReasoningTracer()
    ctx = RunContext(agent_id="test-agent")
    step_data = {"fn": "think", "args": (), "kwargs": {}}
    await tracer.on_step_start(step_data, ctx)
    step_result = {"result": "decision", "confidence": 0.9, "reasoning": "Based on data"}
    await tracer.on_step_end(step_result, ctx)
    trace = tracer.get_trace(ctx.run_id)
    assert len(trace) == 1
    assert trace[0].confidence == 0.9


@pytest.mark.asyncio
async def test_loop_learner_prevents_patterns(tmp_path):
    learner = LoopLearner(max_similar_runs=2, db_path=tmp_path / "test.db")
    ctx = RunContext(agent_id="loop-agent")
    step_data = {"fn": "repeat", "args": (), "kwargs": {}}
    # First two should pass
    await learner.on_step_start(step_data, ctx)
    await learner.on_step_start(step_data, ctx)
    # Third should fail
    with pytest.raises(Exception):
        await learner.on_step_start(step_data, ctx)


@pytest.mark.asyncio
async def test_multi_agent_coordinator_locks_resources():
    coord = MultiAgentCoordinator()
    ctx = RunContext(agent_id="agent1")
    args = {"resource": "db"}
    await coord.before_tool("query", args, ctx)
    # Second agent should fail
    ctx2 = RunContext(agent_id="agent2")
    with pytest.raises(Exception):
        await coord.before_tool("query", {"resource": "db"}, ctx2)