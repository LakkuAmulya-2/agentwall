"""
LangGraph + AgentWall — guarded node decorator example.

Every node is automatically protected: loop detection, timeout,
budget guard, prompt injection scan all fire transparently.
"""
import asyncio
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agentwall import AgentWall, AgentWallConfig
from agentwall.integrations import guarded_node, LangGraphWall


async def main():
    cfg = AgentWallConfig()
    cfg.dashboard.enabled = False

    async with AgentWall(cfg) as wall:

        @guarded_node(wall, node_name="research")
        async def research_node(state: dict) -> dict:
            """Simulated research step."""
            print(f"  research_node: query={state.get('query', '')}")
            return {**state, "research_results": "Found relevant papers on AI safety."}

        @guarded_node(wall, node_name="summarize")
        async def summarize_node(state: dict) -> dict:
            """Simulated summarization step."""
            print(f"  summarize_node: results={state.get('research_results', '')[:40]}")
            return {**state, "summary": "AI safety focuses on alignment, robustness, interpretability."}

        # Simulate graph execution
        async with wall.guard(agent_id="langgraph-demo") as ctx:
            state = {"query": "AI safety 2026"}
            state = await research_node(state)
            state = await summarize_node(state)
            print(f"\nFinal summary: {state['summary']}")
            print(f"Run ID: {ctx.run_id[:8]} | Iterations: {ctx.iteration_count}")

        print("\nLangGraph integration demo complete.")


if __name__ == "__main__":
    asyncio.run(main())
