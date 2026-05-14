"""Advanced CrewAI integration example with AgentWall security."""
import asyncio
from crewai import Agent, Task, Crew, Process
from crewai_tools import ScrapeWebsiteTool, FileReadTool

from agentwall.core.wall import AgentWall
from agentwall.core.config import AgentWallConfig
from agentwall.integrations.crewai_wall import WallAgentCallbackHandler


async def example_basic_crew():
    """Basic CrewAI crew with AgentWall protection."""
    print("\n=== Example 1: Basic Crew with Security ===\n")

    cfg = AgentWallConfig()
    cfg.security.blocked_tools = []  # Allow all tools by default
    cfg.safety.enable_explainability = True
    wall = AgentWall(cfg)
    await wall.start()

    try:
        # Callback handler for AgentWall
        wall_handler = WallAgentCallbackHandler(wall, agent_id="researcher_crew")

        # Create agents
        researcher = Agent(
            role="Research Analyst",
            goal="Find and analyze information",
            backstory="Expert at research",
            tools=[ScrapeWebsiteTool()],
            verbose=True,
            callbacks=[wall_handler],  # AgentWall protection
        )

        writer = Agent(
            role="Content Writer",
            goal="Create engaging content",
            backstory="Expert writer",
            verbose=True,
            callbacks=[wall_handler],
        )

        # Create tasks
        research_task = Task(
            description="Research the latest AI trends",
            expected_output="Summary of AI trends",
            agent=researcher,
        )

        write_task = Task(
            description="Write an article about AI trends",
            expected_output="Engaging article",
            agent=writer,
        )

        # Create and run crew
        crew = Crew(
            agents=[researcher, writer],
            tasks=[research_task, write_task],
            process=Process.hierarchical,
            manager_agent=Agent(
                role="Project Manager",
                goal="Manage the crew",
                backstory="Expert at coordination",
                callbacks=[wall_handler],
            ),
            verbose=True,
        )

        result = crew.kickoff()
        print(f"\nCrew Result:\n{result}")

    finally:
        await wall.stop()


async def example_multi_agent_coordination():
    """Multiple agents with shared state via AgentWall."""
    print("\n=== Example 2: Multi-Agent Coordination ===\n")

    cfg = AgentWallConfig()
    cfg.safety.enable_multi_agent = True
    cfg.reliability.enable_loop_detection = True
    wall = AgentWall(cfg)
    await wall.start()

    try:
        wall_handler = WallAgentCallbackHandler(wall, agent_id="coordinator_crew")

        # Planning agent
        planner = Agent(
            role="Planner",
            goal="Create project plan",
            backstory="Expert planner",
            verbose=True,
            callbacks=[wall_handler],
        )

        # Executor agent
        executor = Agent(
            role="Executor",
            goal="Execute the plan",
            backstory="Expert executor",
            verbose=True,
            callbacks=[wall_handler],
        )

        # Reviewer agent
        reviewer = Agent(
            role="Reviewer",
            goal="Review execution",
            backstory="Expert reviewer",
            verbose=True,
            callbacks=[wall_handler],
        )

        # Tasks with dependencies
        plan_task = Task(
            description="Create detailed plan for the project",
            expected_output="Project plan with steps",
            agent=planner,
        )

        execute_task = Task(
            description="Execute the plan",
            expected_output="Completed execution",
            agent=executor,
        )

        review_task = Task(
            description="Review the execution",
            expected_output="Review report",
            agent=reviewer,
        )

        crew = Crew(
            agents=[planner, executor, reviewer],
            tasks=[plan_task, execute_task, review_task],
            process=Process.sequential,  # Sequential coordination
            verbose=True,
        )

        result = crew.kickoff()
        print(f"\nCoordination Result:\n{result}")

    finally:
        await wall.stop()


async def example_specialized_agents():
    """Specialized agents with role-based access control."""
    print("\n=== Example 3: Specialized Agents with RBAC ===\n")

    cfg = AgentWallConfig()
    cfg.trust.enable_zero_trust = True
    cfg.governance.enable_acl = True
    cfg.security.blocked_tools = ["delete_database", "modify_system"]
    wall = AgentWall(cfg)
    await wall.start()

    try:
        # Data analyst - read-only access
        analyst_handler = WallAgentCallbackHandler(wall, agent_id="analyst", role="analyst")

        analyst = Agent(
            role="Data Analyst",
            goal="Analyze data and provide insights",
            backstory="Expert data analyst",
            verbose=True,
            callbacks=[analyst_handler],
        )

        # Report writer - report generation only
        writer_handler = WallAgentCallbackHandler(wall, agent_id="writer", role="writer")

        writer = Agent(
            role="Report Writer",
            goal="Write comprehensive reports",
            backstory="Expert report writer",
            verbose=True,
            callbacks=[writer_handler],
        )

        # Data engineer - can access databases
        engineer_handler = WallAgentCallbackHandler(wall, agent_id="engineer", role="engineer")

        engineer = Agent(
            role="Data Engineer",
            goal="Manage data infrastructure",
            backstory="Expert data engineer",
            verbose=True,
            callbacks=[engineer_handler],
        )

        # Tasks with role constraints
        analysis_task = Task(
            description="Analyze customer data",
            expected_output="Data insights",
            agent=analyst,
        )

        report_task = Task(
            description="Generate business report",
            expected_output="Executive report",
            agent=writer,
        )

        infrastructure_task = Task(
            description="Ensure data pipeline is healthy",
            expected_output="System status report",
            agent=engineer,
        )

        crew = Crew(
            agents=[analyst, writer, engineer],
            tasks=[analysis_task, report_task, infrastructure_task],
            process=Process.sequential,
            verbose=True,
        )

        result = crew.kickoff()
        print(f"\nSpecialized Crew Result:\n{result}")

    finally:
        await wall.stop()


async def example_compliance_enforced():
    """Crew with compliance enforcement."""
    print("\n=== Example 4: Compliance-Enforced Crew ===\n")

    cfg = AgentWallConfig()
    cfg.governance.enable_compliance_checks = True
    cfg.governance.compliance_standards = ["gdpr", "hipaa", "sox"]
    cfg.security.enable_pii_detection = True
    cfg.security.pii_redact = True
    cfg.safety.enable_constitutional_guard = True
    wall = AgentWall(cfg)
    await wall.start()

    try:
        handler = WallAgentCallbackHandler(wall, agent_id="compliance_crew")

        # Compliance officer
        compliance = Agent(
            role="Compliance Officer",
            goal="Ensure GDPR/HIPAA compliance",
            backstory="Expert in regulations",
            verbose=True,
            callbacks=[handler],
        )

        # Data handler
        data_agent = Agent(
            role="Data Handler",
            goal="Process data securely",
            backstory="Security focused",
            verbose=True,
            callbacks=[handler],
        )

        # Auditor
        auditor = Agent(
            role="Internal Auditor",
            goal="Audit compliance",
            backstory="Expert auditor",
            verbose=True,
            callbacks=[handler],
        )

        compliance_task = Task(
            description="Review and ensure compliance requirements",
            expected_output="Compliance checklist",
            agent=compliance,
        )

        data_task = Task(
            description="Process customer data with privacy controls",
            expected_output="Processed data report",
            agent=data_agent,
        )

        audit_task = Task(
            description="Audit the compliance implementation",
            expected_output="Audit report",
            agent=auditor,
        )

        crew = Crew(
            agents=[compliance, data_agent, auditor],
            tasks=[compliance_task, data_task, audit_task],
            process=Process.hierarchical,
            manager_agent=Agent(
                role="Program Manager",
                goal="Manage compliance program",
                backstory="Expert at coordination",
                callbacks=[handler],
            ),
            verbose=True,
        )

        result = crew.kickoff()
        print(f"\nCompliance Crew Result:\n{result}")

    finally:
        await wall.stop()


async def example_self_learning_crew():
    """Crew that learns from patterns via AgentWall."""
    print("\n=== Example 5: Self-Learning Crew ===\n")

    cfg = AgentWallConfig()
    cfg.safety.enable_self_learning = True
    cfg.safety.enable_explainability = True
    cfg.reliability.enable_loop_detection = True
    wall = AgentWall(cfg)
    await wall.start()

    try:
        handler = WallAgentCallbackHandler(wall, agent_id="learning_crew")

        # Problem solver that learns
        solver = Agent(
            role="Problem Solver",
            goal="Solve problems and learn from patterns",
            backstory="Adaptive problem solver",
            verbose=True,
            callbacks=[handler],
        )

        # Optimizer
        optimizer = Agent(
            role="Optimizer",
            goal="Improve based on lessons learned",
            backstory="Expert optimizer",
            verbose=True,
            callbacks=[handler],
        )

        solve_task = Task(
            description="Solve technical problem with learning",
            expected_output="Solution with reasoning",
            agent=solver,
        )

        optimize_task = Task(
            description="Optimize the solution based on learnings",
            expected_output="Optimized solution",
            agent=optimizer,
        )

        crew = Crew(
            agents=[solver, optimizer],
            tasks=[solve_task, optimize_task],
            process=Process.sequential,
            verbose=True,
        )

        result = crew.kickoff()
        print(f"\nLearning Crew Result:\n{result}")

    finally:
        await wall.stop()


async def main():
    """Run all examples."""
    print("=" * 60)
    print("AgentWall + CrewAI Integration Examples")
    print("=" * 60)

    try:
        # Note: Some examples require API keys
        print("\nNote: Examples use mock data. Set API keys for real execution.")

        # Uncomment to run:
        # await example_basic_crew()
        # await example_multi_agent_coordination()
        # await example_specialized_agents()
        await example_compliance_enforced()
        # await example_self_learning_crew()

        print("\n" + "=" * 60)
        print("All examples completed!")
        print("Check audit logs for compliance and security traces.")
        print("=" * 60)

    except Exception as e:
        print(f"Error: {e}")


if __name__ == "__main__":
    asyncio.run(main())
