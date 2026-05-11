"""
LangChain + AgentWall integration example.

Shows how to add AgentWallCallbackHandler to any LangChain agent
with zero changes to agent logic.
"""
import asyncio
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agentwall import AgentWall, AgentWallConfig
from agentwall.integrations import AgentWallCallbackHandler


async def main():
    cfg = AgentWallConfig()
    cfg.dashboard.enabled = False

    async with AgentWall(cfg) as wall:
        handler = AgentWallCallbackHandler(wall)

        # Example: wrap any LangChain runnable
        # from langchain_openai import ChatOpenAI
        # from langchain_core.prompts import ChatPromptTemplate
        #
        # llm = ChatOpenAI(model="gpt-4o")
        # prompt = ChatPromptTemplate.from_messages([("user", "{input}")])
        # chain = prompt | llm
        #
        # async with wall.guard(agent_id="langchain-demo") as ctx:
        #     result = await chain.ainvoke(
        #         {"input": "What is prompt injection?"},
        #         config={"callbacks": [handler]}
        #     )
        #     print(result.content)

        print("LangChain integration ready.")
        print("Add AgentWallCallbackHandler to your chain config={}  callbacks list.")
        print(f"Wall status: started={wall._started}")


if __name__ == "__main__":
    asyncio.run(main())
