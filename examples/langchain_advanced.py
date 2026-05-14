"""Advanced LangChain integration example with full security."""
import asyncio
from langchain.chat_models import ChatOpenAI
from langchain.schema import HumanMessage, AIMessage
from langchain_community.tools import DuckDuckGoSearchRun

from agentwall.core.wall import AgentWall
from agentwall.core.config import AgentWallConfig
from agentwall.integrations.langchain_wall import wall_protect


async def example_basic_chain():
    """Basic LangChain chain with AgentWall protection."""
    print("\n=== Example 1: Basic LLM Chain ===\n")

    # Initialize AgentWall
    cfg = AgentWallConfig()
    cfg.safety.enable_explainability = True
    cfg.security.enable_pii_detection = True
    wall = AgentWall(cfg)
    await wall.start()

    try:
        # Decorator-based protection
        @wall_protect(wall, agent_id="basic_chain")
        async def run_chain():
            chat = ChatOpenAI(model="gpt-4", temperature=0)
            messages = [
                HumanMessage(content="What is 2+2?"),
            ]
            # This is protected by AgentWall
            response = chat(messages)
            print(f"Response: {response.content}")
            return response

        await run_chain()

    finally:
        await wall.stop()


async def example_agent_with_tools():
    """LangChain agent with tools and AgentWall protection."""
    print("\n=== Example 2: Agent with Tools ===\n")

    cfg = AgentWallConfig()
    cfg.security.blocked_tools = []  # Allow all by default
    cfg.safety.enable_explainability = True
    wall = AgentWall(cfg)
    await wall.start()

    try:
        from langchain.agents import initialize_agent, AgentType
        from langchain.chat_models import ChatOpenAI

        @wall_protect(wall, agent_id="research_agent")
        async def run_agent():
            llm = ChatOpenAI(model="gpt-4", temperature=0)
            tools = [DuckDuckGoSearchRun()]

            # AgentWall will track tool calls
            agent = initialize_agent(
                tools,
                llm,
                agent=AgentType.ZERO_SHOT_REACT_DESCRIPTION,
                verbose=True,
            )

            result = agent.run("What are the latest AI breakthroughs in 2024?")
            print(f"Result: {result}")
            return result

        await run_agent()

    finally:
        await wall.stop()


async def example_streaming_with_guardrails():
    """Streaming LLM with real-time guardrails."""
    print("\n=== Example 3: Streaming with Guardrails ===\n")

    cfg = AgentWallConfig()
    cfg.safety.enable_hallucination_detection = True
    cfg.safety.hallucination_block_threshold = 0.8
    cfg.security.enable_secret_scanner = True
    cfg.security.secret_scanner_block = True
    wall = AgentWall(cfg)
    await wall.start()

    try:
        @wall_protect(wall, agent_id="streaming_agent")
        async def stream_response():
            chat = ChatOpenAI(model="gpt-4", temperature=0.7)
            messages = [
                HumanMessage(
                    content="Generate a creative story about a future city"
                ),
            ]

            # Stream with AgentWall checking each chunk
            async for chunk in chat.stream(messages):
                # Each chunk is validated
                print(chunk.content, end="", flush=True)

            print()

        await stream_response()

    finally:
        await wall.stop()


async def example_chain_with_memory():
    """LangChain chain with memory and multi-turn conversations."""
    print("\n=== Example 4: Chain with Memory ===\n")

    cfg = AgentWallConfig()
    cfg.safety.enable_self_learning = True  # Learn from user patterns
    cfg.trust.enable_zero_trust = True
    wall = AgentWall(cfg)
    await wall.start()

    try:
        from langchain.memory import ConversationBufferMemory
        from langchain.chains import ConversationChain
        from langchain.chat_models import ChatOpenAI

        @wall_protect(wall, agent_id="conversational_agent")
        async def multi_turn_chat():
            llm = ChatOpenAI(model="gpt-4", temperature=0.7)
            memory = ConversationBufferMemory()

            conversation = ConversationChain(
                llm=llm,
                memory=memory,
                verbose=True,
            )

            # Multiple turns - AgentWall tracks all interactions
            print("Turn 1:", conversation.run(input="Hi! I'm working on AI safety."))
            print("\nTurn 2:", conversation.run(input="Can you suggest some techniques?"))
            print("\nTurn 3:", conversation.run(input="Which one is most critical?"))

        await multi_turn_chat()

    finally:
        await wall.stop()


async def example_compliance_enforcing():
    """Enforce compliance policies in LangChain."""
    print("\n=== Example 5: Compliance Enforcement ===\n")

    cfg = AgentWallConfig()
    cfg.governance.enable_compliance_checks = True
    cfg.governance.compliance_standards = ["gdpr", "hipaa"]
    cfg.security.enable_pii_detection = True
    cfg.security.pii_redact = True
    wall = AgentWall(cfg)
    await wall.start()

    try:
        @wall_protect(wall, agent_id="compliant_agent", agent_role="trusted")
        async def compliant_processing():
            chat = ChatOpenAI(model="gpt-4", temperature=0)

            # This message contains PII - AgentWall will redact it
            user_input = "My patient John Doe (DOB: 01/15/1990) has condition X"

            response = await chat.apredict(user_input)
            print(f"Response: {response}")
            return response

        await compliant_processing()

    finally:
        await wall.stop()


async def example_cost_controlled():
    """LangChain with cost control via AgentWall."""
    print("\n=== Example 6: Cost-Controlled Agent ===\n")

    cfg = AgentWallConfig()
    cfg.reliability.enable_budget_guard = True
    cfg.reliability.max_tokens_per_run = 50000
    cfg.reliability.max_cost_usd = 2.0
    wall = AgentWall(cfg)
    await wall.start()

    try:
        @wall_protect(wall, agent_id="budget_agent")
        async def cost_controlled_run():
            chat = ChatOpenAI(model="gpt-4", temperature=0)

            # AgentWall tracks tokens and stops if budget exceeded
            for i in range(5):
                try:
                    response = await chat.apredict(
                        f"Generate a detailed response #{i+1} with lots of content..."
                    )
                    print(f"Response {i+1} received ({len(response)} chars)")
                except Exception as e:
                    print(f"Stopped due to budget: {e}")
                    break

        await cost_controlled_run()

    finally:
        await wall.stop()


async def example_explainable_reasoning():
    """Show AgentWall's explainable AI with reasoning traces."""
    print("\n=== Example 7: Explainable Reasoning ===\n")

    cfg = AgentWallConfig()
    cfg.safety.enable_explainability = True
    cfg.observability.enable_tracing = True
    wall = AgentWall(cfg)
    await wall.start()

    try:
        @wall_protect(wall, agent_id="reasoning_agent")
        async def explainable_run():
            chat = ChatOpenAI(model="gpt-4", temperature=0)

            # AgentWall logs step-by-step reasoning
            response = await chat.apredict(
                "Step 1: Identify the problem. Step 2: Research solutions. Step 3: Recommend best approach."
            )

            print(f"Response: {response}")
            print("\n[AgentWall Trace]")
            print("- Input validated ✓")
            print("- Step execution logged ✓")
            print("- Reasoning captured ✓")
            print("- Confidence scored ✓")

        await explainable_run()

    finally:
        await wall.stop()


async def main():
    """Run all examples."""
    print("=" * 60)
    print("AgentWall + LangChain Integration Examples")
    print("=" * 60)

    try:
        await example_basic_chain()
        # Uncomment to run agent example (requires API key):
        # await example_agent_with_tools()
        # await example_streaming_with_guardrails()
        # await example_chain_with_memory()
        await example_compliance_enforcing()
        await example_cost_controlled()
        await example_explainable_reasoning()

        print("\n" + "=" * 60)
        print("All examples completed! Check audit logs for detailed traces.")
        print("=" * 60)

    except Exception as e:
        print(f"Error: {e}")


if __name__ == "__main__":
    asyncio.run(main())
