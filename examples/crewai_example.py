"""
CrewAI + AgentWall — protected crew and guarded tools.
"""
import asyncio
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agentwall import AgentWall, AgentWallConfig
from agentwall.integrations import guarded_tool, CrewAIWall


async def main():
    cfg = AgentWallConfig()
    cfg.dashboard.enabled = False

    async with AgentWall(cfg) as wall:

        # Wrap a tool function with AgentWall protection
        @guarded_tool(wall, tool_name="web_search")
        def search_web(query: str) -> str:
            return f"Search results for: {query}"

        @guarded_tool(wall, tool_name="read_file")
        def read_document(path: str) -> str:
            return f"Contents of {path}"

        # Test safe tool call
        async with wall.guard(agent_id="crewai-demo") as ctx:
            result = search_web("AI agent security 2026")
            print(f"Safe tool result: {result}")

        # Test blocked tool call (path traversal)
        print("\nTesting path traversal attack on read_document...")
        async with wall.guard(agent_id="crewai-attacker") as ctx:
            result = read_document("../../etc/passwd")
            print(f"Result: {result}")  # Will be blocked message

        print("\nCrewAI integration demo complete.")

        # Full Crew usage (requires crewai installed):
        # from crewai import Agent, Task, Crew
        # agent = Agent(role="Researcher", goal="Research AI security", ...)
        # task = Task(description="Research prompt injection attacks", agent=agent)
        # crew = Crew(agents=[agent], tasks=[task])
        # protected_crew = CrewAIWall(wall).wrap(crew)
        # result = protected_crew.kickoff(inputs={"topic": "AI safety"})


if __name__ == "__main__":
    asyncio.run(main())
