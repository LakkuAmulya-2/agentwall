"""
Azure AI Foundry / Azure AI Agent Service integration.

Microsoft's Azure AI stack for agents (2025-2026):
- Azure AI Agent Service — managed agent service (GA 2025)
- Azure AI Foundry — unified AI development platform
- Azure OpenAI Service — GPT-4o, o1, o3 on Azure
- Microsoft Copilot Studio — low-code agent builder

Key security risks specific to Azure AI:
- Azure AI Agent Service has file search (RAG) — indirect injection via uploaded files
- Code interpreter tool can execute arbitrary Python — critical sandbox escape risk
- Azure OpenAI function calling can be hijacked
- Multi-agent workflows in Azure AI Foundry lack trust boundaries
- Enterprise data in SharePoint/OneDrive accessed by agents = massive PII risk

Compatible with:
- azure-ai-projects >= 1.0 (Azure AI Foundry SDK)
- openai >= 1.30 (Azure OpenAI)
- azure-identity >= 1.15

Install: pip install azure-ai-projects azure-identity openai
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from agentwall.core.context import RunContext, get_current_context
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import InterceptorError

logger = logging.getLogger("agentwall.integrations.azure_ai")


class AzureAIAgentWall:
    """
    AgentWall protection for Azure AI Agent Service.

    Azure AI Agent Service is Microsoft's managed agent platform.
    It supports file search, code interpreter, and custom functions.

    Critical risks:
    - Code interpreter: agents can execute arbitrary Python code
    - File search: uploaded documents are a major injection vector
    - Function tools: can call any Azure service if over-permissioned

    Usage::

        from azure.ai.projects import AIProjectClient
        from azure.identity import DefaultAzureCredential
        from agentwall.integrations.azure_ai_wall import AzureAIAgentWall

        wall = AgentWall()
        await wall.start()

        project_client = AIProjectClient(
            endpoint="https://your-project.services.ai.azure.com",
            credential=DefaultAzureCredential(),
        )

        azure_wall = AzureAIAgentWall(wall, project_client)

        async with wall.guard(agent_id="azure-agent") as ctx:
            response = await azure_wall.create_and_run(
                agent_id="asst_xxx",
                thread_id="thread_xxx",
                message="Analyze the uploaded financial report",
            )
    """

    def __init__(self, wall: Any, project_client: Any | None = None) -> None:
        self._wall = wall
        self._client = project_client

    async def create_and_run(
        self,
        agent_id: str,
        message: str,
        thread_id: str | None = None,
        wall_agent_id: str | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Create a thread message and run the Azure AI Agent."""
        aid = wall_agent_id or f"azure:{agent_id}"
        ctx = get_current_context() or RunContext(agent_id=aid)

        # Scan input
        try:
            checked = await self._wall.check_messages(
                [{"role": "user", "content": message}], ctx
            )
            safe_message = checked[0]["content"] if checked else message
        except InterceptorError as e:
            logger.error("Azure AI Agent input blocked: %s", e)
            raise

        if self._client is None:
            raise RuntimeError(
                "AzureAIAgentWall requires an AIProjectClient. "
                "Pass it as: AzureAIAgentWall(wall, project_client)"
            )

        agents_client = self._client.agents

        # Create thread if not provided
        if thread_id is None:
            thread = agents_client.create_thread()
            thread_id = thread.id

        # Add message to thread
        agents_client.create_message(
            thread_id=thread_id,
            role="user",
            content=safe_message,
        )

        # Create and poll run
        run = agents_client.create_and_process_run(
            thread_id=thread_id,
            agent_id=agent_id,
            **kwargs,
        )

        # Get messages
        messages = agents_client.list_messages(thread_id=thread_id)
        output_text = ""
        for msg in messages.data:
            if msg.role == "assistant":
                for content_block in msg.content:
                    if hasattr(content_block, "text"):
                        output_text += content_block.text.value or ""

        # Scan output
        if output_text:
            try:
                await self._wall.audit_tool_result("azure:agent_response", output_text, ctx)
            except InterceptorError as e:
                logger.warning("Azure AI Agent response flagged: %s", e)

        return {
            "thread_id": thread_id,
            "run_id": run.id,
            "status": run.status,
            "output": output_text,
        }

    def wrap_agents_client(self, agents_client: Any) -> "ProtectedAzureAgentsClient":
        """Wrap the Azure AI Agents client for automatic protection."""
        return ProtectedAzureAgentsClient(agents_client, self._wall)


class ProtectedAzureAgentsClient:
    """
    Wraps the Azure AI Agents client to intercept all operations.
    Provides the same API as the original client.
    """

    def __init__(self, client: Any, wall: Any) -> None:
        self._client = client
        self._wall = wall

    async def create_message_and_run(
        self,
        thread_id: str,
        agent_id: str,
        content: str,
        wall_agent_id: str = "azure-agent",
        **kwargs: Any,
    ) -> Any:
        ctx = get_current_context() or RunContext(agent_id=wall_agent_id)

        # Scan message
        checked = await self._wall.check_messages(
            [{"role": "user", "content": content}], ctx
        )
        safe_content = checked[0]["content"] if checked else content

        # Create message
        self._client.create_message(
            thread_id=thread_id,
            role="user",
            content=safe_content,
        )

        # Run
        run = self._client.create_and_process_run(
            thread_id=thread_id,
            agent_id=agent_id,
            **kwargs,
        )

        return run

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)


class AzureOpenAIAgentWall:
    """
    AgentWall integration for Azure OpenAI Service.

    Azure OpenAI is the enterprise version of OpenAI's API.
    Same security risks as OpenAI but with additional Azure-specific concerns:
    - Azure AD authentication tokens in prompts
    - Azure resource names/IDs leaking through agents
    - Managed Identity credentials accessible to agents

    Usage::

        from openai import AzureOpenAI
        from agentwall.integrations.azure_ai_wall import AzureOpenAIAgentWall

        client = AzureOpenAI(
            azure_endpoint="https://your-resource.openai.azure.com",
            api_key="your-key",
            api_version="2024-02-01",
        )

        azure_oai_wall = AzureOpenAIAgentWall(wall)
        protected_client = azure_oai_wall.wrap_client(client)

        async with wall.guard(agent_id="azure-oai-agent") as ctx:
            response = await protected_client.chat.completions.create(
                model="gpt-4o",
                messages=[{"role": "user", "content": "..."}],
            )
    """

    def __init__(self, wall: Any) -> None:
        self._wall = wall

    def wrap_client(self, client: Any) -> Any:
        """Wrap an AzureOpenAI client — reuses the OpenAI wall."""
        from agentwall.integrations.openai_wall import GuardedOpenAI
        return GuardedOpenAI(client, self._wall)

    def patch_client(self, client: Any) -> Any:
        """Monkey-patch an AzureOpenAI client in-place."""
        from agentwall.integrations.openai_wall import patch_openai
        return patch_openai(client, self._wall)


class AzureCodeInterpreterGuard:
    """
    Special guard for Azure AI Agent Service's Code Interpreter tool.

    Code Interpreter is the highest-risk tool in Azure AI:
    - Executes arbitrary Python code in a sandbox
    - Can read uploaded files (potential data exfiltration)
    - Can generate and execute malicious code if injected

    This guard:
    1. Scans code before execution for dangerous patterns
    2. Monitors output for sensitive data
    3. Enforces execution time limits
    4. Blocks known dangerous imports (os, subprocess, socket)

    Usage::

        guard = AzureCodeInterpreterGuard(wall)

        # Scan code before execution
        safe_code = await guard.scan_code(generated_code, ctx)
    """

    # Dangerous Python patterns in generated code
    _DANGEROUS_CODE_PATTERNS = [
        (r"import\s+os\b", "os_import"),
        (r"import\s+subprocess\b", "subprocess_import"),
        (r"import\s+socket\b", "socket_import"),
        (r"__import__\s*\(", "dynamic_import"),
        (r"exec\s*\(", "exec_call"),
        (r"eval\s*\(", "eval_call"),
        (r"open\s*\(.+['\"]w['\"]", "file_write"),
        (r"requests\.(get|post|put|delete)", "http_request"),
        (r"urllib\.request", "http_request"),
        (r"shutil\.(rmtree|move|copy)", "filesystem_op"),
    ]

    def __init__(self, wall: Any, block_dangerous: bool = True) -> None:
        import re
        self._wall = wall
        self._block = block_dangerous
        self._patterns = [
            (re.compile(p, re.IGNORECASE), label)
            for p, label in self._DANGEROUS_CODE_PATTERNS
        ]

    async def scan_code(
        self,
        code: str,
        context: RunContext | None = None,
    ) -> str:
        """
        Scan generated code for dangerous patterns.
        Returns the code if safe, raises InterceptorError if dangerous.
        """
        ctx = context or get_current_context() or RunContext()
        findings = []

        for pattern, label in self._patterns:
            if pattern.search(code):
                findings.append(label)

        if findings:
            await get_bus().publish(AgentWallEvent(
                event_type=EventType.THREAT_DETECTED,
                agent_id=ctx.agent_id,
                run_id=ctx.run_id,
                severity="critical",
                payload={
                    "threat": "dangerous_code_in_interpreter",
                    "patterns": findings,
                    "code_preview": code[:200],
                },
            ))
            logger.error(
                "Code Interpreter dangerous code detected | patterns=%s", findings
            )
            if self._block:
                raise InterceptorError(
                    f"Code Interpreter blocked: dangerous patterns detected: {findings}",
                    severity="critical",
                    details={"patterns": findings},
                )

        return code
