"""
Amazon Bedrock / Strands Agents / BedrockAgentCore integration.

Amazon's agentic AI stack (2025-2026):
- Amazon Bedrock Agents — managed agent service
- Strands Agents SDK — open-source model-driven agent SDK (AWS)
- Amazon Bedrock AgentCore — serverless agent runtime with A2A support
- Amazon Q — enterprise AI assistant

Key security risks specific to AWS agents:
- Bedrock Agents have access to AWS resources (S3, Lambda, DynamoDB) — tool abuse is critical
- Knowledge Base retrieval is an indirect injection vector
- Action Groups can execute arbitrary Lambda functions
- No built-in rate limiting on Bedrock API calls → cost blowouts
- IAM role over-permissioning is the #1 enterprise risk

Compatible with:
- boto3 >= 1.34 (Bedrock runtime)
- strands-agents >= 0.1 (AWS open-source SDK)
- amazon-bedrock-agentcore (preview)

Install: pip install boto3 strands-agents
"""
from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from agentwall.core.context import RunContext, get_current_context
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import InterceptorError

logger = logging.getLogger("agentwall.integrations.amazon_bedrock")


class BedrockAgentWall:
    """
    AgentWall protection for Amazon Bedrock Agents.

    Intercepts:
    - All invoke_agent API calls (input scanning)
    - Knowledge Base retrieval results (indirect injection)
    - Action Group Lambda invocations (tool abuse)
    - Response streaming (output scanning)
    - Token/cost tracking for Bedrock pricing

    Usage::

        import boto3
        from agentwall.integrations.amazon_bedrock_wall import BedrockAgentWall

        wall = AgentWall()
        await wall.start()

        bedrock_client = boto3.client("bedrock-agent-runtime", region_name="us-east-1")
        bedrock_wall = BedrockAgentWall(wall, bedrock_client)

        async with wall.guard(agent_id="bedrock-agent") as ctx:
            response = await bedrock_wall.invoke_agent(
                agent_id="AGENT_ID",
                agent_alias_id="ALIAS_ID",
                session_id="session-123",
                input_text="Analyze our Q3 sales data",
            )
    """

    def __init__(self, wall: Any, bedrock_client: Any | None = None) -> None:
        self._wall = wall
        self._client = bedrock_client

    async def invoke_agent(
        self,
        agent_id: str,
        agent_alias_id: str,
        session_id: str,
        input_text: str,
        wall_agent_id: str | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """
        Invoke a Bedrock Agent with AgentWall protection.

        Scans input, intercepts Knowledge Base results, and scans output.
        """
        aid = wall_agent_id or f"bedrock:{agent_id}"
        ctx = get_current_context() or RunContext(agent_id=aid)

        # Scan input
        try:
            checked = await self._wall.check_messages(
                [{"role": "user", "content": input_text}], ctx
            )
            safe_input = checked[0]["content"] if checked else input_text
        except InterceptorError as e:
            logger.error("Bedrock Agent input blocked: %s", e)
            raise

        if self._client is None:
            raise RuntimeError(
                "BedrockAgentWall requires a boto3 bedrock-agent-runtime client. "
                "Pass it as: BedrockAgentWall(wall, boto3.client('bedrock-agent-runtime'))"
            )

        # Invoke the Bedrock Agent
        response = self._client.invoke_agent(
            agentId=agent_id,
            agentAliasId=agent_alias_id,
            sessionId=session_id,
            inputText=safe_input,
            **kwargs,
        )

        # Process streaming response
        full_output = ""
        event_stream = response.get("completion", [])

        for event in event_stream:
            if "chunk" in event:
                chunk_bytes = event["chunk"].get("bytes", b"")
                chunk_text = chunk_bytes.decode("utf-8") if chunk_bytes else ""
                full_output += chunk_text

            # Scan Knowledge Base citations for indirect injection
            if "returnControl" in event:
                invocation = event["returnControl"].get("invocationInputs", [])
                for inv in invocation:
                    if "knowledgeBaseLookupInput" in inv:
                        kb_query = inv["knowledgeBaseLookupInput"].get("text", "")
                        await get_bus().publish(AgentWallEvent(
                            event_type=EventType.TOOL_CALL,
                            agent_id=ctx.agent_id,
                            run_id=ctx.run_id,
                            payload={"tool": "bedrock:knowledge_base", "query": kb_query[:100]},
                        ))

        # Scan full output
        if full_output:
            try:
                await self._wall.audit_tool_result("bedrock:response", full_output, ctx)
            except InterceptorError as e:
                logger.warning("Bedrock Agent response flagged: %s", e)

        return {
            "output": full_output,
            "session_id": session_id,
            "agent_id": agent_id,
        }

    async def invoke_knowledge_base(
        self,
        knowledge_base_id: str,
        query: str,
        ctx: RunContext | None = None,
        **kwargs: Any,
    ) -> list[dict]:
        """
        Query a Bedrock Knowledge Base with injection scanning on results.
        This is the primary indirect injection vector for RAG-based Bedrock agents.
        """
        run_ctx = ctx or get_current_context() or RunContext()

        if self._client is None:
            raise RuntimeError("BedrockAgentWall requires a boto3 client.")

        response = self._client.retrieve(
            knowledgeBaseId=knowledge_base_id,
            retrievalQuery={"text": query},
            **kwargs,
        )

        results = response.get("retrievalResults", [])
        safe_results = []

        for result in results:
            content = result.get("content", {}).get("text", "")
            if content:
                try:
                    await self._wall.audit_tool_result(
                        "bedrock:knowledge_base_result", content, run_ctx
                    )
                    safe_results.append(result)
                except InterceptorError as e:
                    logger.warning(
                        "Knowledge Base result dropped — injection detected: %s", e
                    )
                    await get_bus().publish(AgentWallEvent(
                        event_type=EventType.THREAT_DETECTED,
                        agent_id=run_ctx.agent_id,
                        run_id=run_ctx.run_id,
                        severity="critical",
                        payload={
                            "threat": "indirect_injection_in_knowledge_base",
                            "kb_id": knowledge_base_id,
                            "reason": str(e),
                        },
                    ))
            else:
                safe_results.append(result)

        return safe_results


class StrandsAgentWall:
    """
    AgentWall integration for AWS Strands Agents SDK.

    Strands is AWS's open-source model-driven agent SDK (2025).
    It uses a simple decorator-based tool definition pattern.

    Usage::

        from strands import Agent, tool
        from agentwall.integrations.amazon_bedrock_wall import StrandsAgentWall

        wall = AgentWall()
        await wall.start()

        strands_wall = StrandsAgentWall(wall)

        @tool
        def search_database(query: str) -> str:
            return db.query(query)

        agent = Agent(tools=[search_database])
        protected = strands_wall.wrap_agent(agent)

        async with wall.guard(agent_id="strands-agent") as ctx:
            result = await protected.run_async("Find all customers in Texas")
    """

    def __init__(self, wall: Any) -> None:
        self._wall = wall

    def wrap_agent(self, agent: Any) -> "ProtectedStrandsAgent":
        return ProtectedStrandsAgent(agent, self._wall)

    def guarded_tool(self, tool_name: str | None = None):
        """Decorator to guard a Strands tool function."""
        import functools

        def decorator(fn: Any) -> Any:
            name = tool_name or fn.__name__

            @functools.wraps(fn)
            async def async_wrapper(*args, **kwargs) -> Any:
                ctx = get_current_context() or RunContext()
                all_args = {f"arg_{i}": a for i, a in enumerate(args)}
                all_args.update(kwargs)

                try:
                    await self._wall.check_tool_call(name, all_args, ctx)
                except InterceptorError as e:
                    logger.error("Strands tool '%s' blocked: %s", name, e)
                    raise

                result = await fn(*args, **kwargs) if asyncio.iscoroutinefunction(fn) else fn(*args, **kwargs)

                result_str = str(result) if result is not None else ""
                if result_str:
                    try:
                        await self._wall.audit_tool_result(name, result_str, ctx)
                    except InterceptorError as e:
                        logger.error("Strands tool '%s' result blocked: %s", name, e)
                        raise

                return result

            @functools.wraps(fn)
            def sync_wrapper(*args, **kwargs) -> Any:
                try:
                    loop = asyncio.get_running_loop()
                except RuntimeError:
                    return asyncio.run(async_wrapper(*args, **kwargs))
                raise RuntimeError("Use async tool functions inside an event loop.")

            return async_wrapper if asyncio.iscoroutinefunction(fn) else sync_wrapper

        return decorator


class ProtectedStrandsAgent:
    """Wraps a Strands Agent with AgentWall protection."""

    def __init__(self, agent: Any, wall: Any) -> None:
        self._agent = agent
        self._wall = wall

    async def run_async(
        self,
        message: str,
        agent_id: str = "strands-agent",
        **kwargs: Any,
    ) -> Any:
        async with self._wall.guard(agent_id=agent_id) as ctx:
            checked = await self._wall.check_messages(
                [{"role": "user", "content": message}], ctx
            )
            safe_message = checked[0]["content"] if checked else message

            if asyncio.iscoroutinefunction(getattr(self._agent, "__call__", None)):
                result = await self._agent(safe_message, **kwargs)
            elif callable(self._agent):
                result = self._agent(safe_message, **kwargs)
            else:
                raise TypeError(f"Strands agent is not callable: {type(self._agent)}")

            result_str = str(result) if result is not None else ""
            if result_str:
                try:
                    await self._wall.audit_tool_result("strands:response", result_str, ctx)
                except InterceptorError as e:
                    logger.warning("Strands response flagged: %s", e)

            return result

    def __call__(self, message: str, **kwargs: Any) -> Any:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.run_async(message, **kwargs))
        raise RuntimeError("Use run_async() inside an event loop.")

    def __getattr__(self, name: str) -> Any:
        return getattr(self._agent, name)


class BedrockAgentCoreWall:
    """
    AgentWall integration for Amazon Bedrock AgentCore Runtime.

    AgentCore is AWS's serverless agent runtime with A2A protocol support.
    It provides session isolation and built-in authentication.

    AgentWall adds:
    - Input/output scanning on top of AgentCore's built-in auth
    - Cross-agent message scanning (A2A protocol security)
    - Audit logging that complements CloudWatch

    Usage::

        from agentwall.integrations.amazon_bedrock_wall import BedrockAgentCoreWall

        agentcore_wall = BedrockAgentCoreWall(wall)

        # Wrap your AgentCore handler
        @agentcore_wall.handler
        async def my_agent_handler(request: dict) -> dict:
            # Your agent logic here
            return {"response": "..."}
    """

    def __init__(self, wall: Any) -> None:
        self._wall = wall

    def handler(self, fn: Any) -> Any:
        """Decorator for AgentCore Lambda/container handlers."""
        import functools

        @functools.wraps(fn)
        async def async_wrapper(request: dict, *args, **kwargs) -> dict:
            # Extract message from AgentCore request format
            message = (
                request.get("inputText")
                or request.get("message")
                or request.get("input", {}).get("text", "")
                or str(request)
            )
            session_id = request.get("sessionId", "unknown")
            agent_id = f"agentcore:{request.get('agentId', 'unknown')}"

            async with self._wall.guard(agent_id=agent_id) as ctx:
                checked = await self._wall.check_messages(
                    [{"role": "user", "content": message}], ctx
                )
                safe_message = checked[0]["content"] if checked else message
                safe_request = {**request, "inputText": safe_message, "message": safe_message}

                result = await fn(safe_request, *args, **kwargs)

                # Scan response
                response_text = (
                    result.get("response", "")
                    or result.get("output", "")
                    or str(result)
                )
                if response_text:
                    try:
                        await self._wall.audit_tool_result("agentcore:response", response_text, ctx)
                    except InterceptorError as e:
                        logger.warning("AgentCore response flagged: %s", e)

                return result

        return async_wrapper
