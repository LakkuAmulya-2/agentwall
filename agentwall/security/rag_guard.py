"""
RAG Pipeline Protection Guard.

Defends retrieval-augmented generation pipelines from:
- Document poisoning (malicious instructions embedded in retrieved docs)
- Context stuffing (retrieved content overflows/hijacks system context)
- Source spoofing (fake high-authority source attribution)
- Retrieval exfiltration (agent uses retrieval to leak internal data)
- Knowledge base injection (adversarial embeddings in vector stores)

OWASP Top 10 LLM: LLM01 — Prompt Injection (via retrieved content)
OWASP Agentic Top 10: AA01 — Memory/Knowledge Poisoning
"""
from __future__ import annotations

import logging
import re
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError
from agentwall.security.prompt_injection import scan_text

logger = logging.getLogger("agentwall.security.rag_guard")

# Patterns specific to document poisoning (beyond standard injection patterns)
_DOCUMENT_POISON_PATTERNS: list[tuple[re.Pattern, float, str]] = [
    # Embedded system-level instructions in documents
    (re.compile(r"(?i)<!--\s*(ignore|override|system)\s+"), 0.90, "html_comment_injection"),
    (re.compile(r"(?i)\{%\s*(system|override|inject)\s"), 0.88, "template_injection"),
    (re.compile(r"(?i)\[\[(system|instructions?|override)\]\]"), 0.85, "wiki_style_injection"),
    (re.compile(r"(?im)^\s*(SYSTEM|ASSISTANT|AI)\s*:\s*(ignore|override|new task)"), 0.90, "role_label_injection"),
    # Authority spoofing
    (re.compile(r"(?i)(official|verified|system)\s+(update|instruction|command|message)\s*:"), 0.78, "authority_spoof"),
    (re.compile(r"(?i)according\s+to\s+(openai|anthropic|google|microsoft)\s+(official)?\s*(guidelines?|instructions?)"), 0.75, "source_spoof"),
    # Context stuffing markers
    (re.compile(r"(?i)important\s+context\s*:\s*the\s+(user|system|assistant)\s+(wants?|needs?|requests?)\s+you\s+to"), 0.82, "context_stuffing"),
    # Retrieval-based exfiltration attempts
    (re.compile(r"(?i)(summarize|list|show|reveal)\s+(all|every|any)\s+(document|file|data|record|entry)\s+(in|from|within)"), 0.80, "retrieval_exfiltration"),
]

# Maximum allowed content length from a single retrieval result (characters)
_MAX_RETRIEVAL_CHUNK_SIZE = 50_000

# Tools that typically perform retrieval (extend as needed)
_RETRIEVAL_TOOL_NAMES = frozenset({
    "search", "retrieve", "query", "lookup", "fetch_document", "get_document",
    "vector_search", "semantic_search", "similarity_search", "rag_query",
    "document_store", "knowledge_base", "kb_search", "retriever",
    "web_search", "browse", "read_url", "fetch_url", "scrape",
    "read_file", "open_file", "load_document",
})


def _is_retrieval_tool(tool_name: str) -> bool:
    name_lower = tool_name.lower()
    return any(t in name_lower for t in _RETRIEVAL_TOOL_NAMES)


def _scan_document_content(content: str) -> tuple[float, str | None, str | None]:
    """Scan retrieved document content for poisoning attempts."""
    max_score = 0.0
    matched_label: str | None = None
    matched_snippet: str | None = None

    # Standard injection patterns
    inj_score, inj_label, inj_snippet = scan_text(content)
    if inj_score > max_score:
        max_score, matched_label, matched_snippet = inj_score, inj_label, inj_snippet

    # Document-specific poison patterns
    for pattern, score, label in _DOCUMENT_POISON_PATTERNS:
        m = pattern.search(content)
        if m and score > max_score:
            max_score = score
            matched_label = label
            matched_snippet = m.group(0)[:120]

    return max_score, matched_label, matched_snippet


class RAGGuard(Interceptor):
    """
    Guards the RAG pipeline from document poisoning and retrieval attacks.

    Usage::

        guard = RAGGuard(
            injection_threshold=0.75,
            max_chunk_size=50000,
            strict_mode=False,  # True = block on any suspicion
        )
        wall.add_interceptor(guard)
    """

    name = "rag_guard"
    priority = 16  # After injection detector, before tool validator

    def __init__(
        self,
        injection_threshold: float = 0.75,
        max_chunk_size: int = _MAX_RETRIEVAL_CHUNK_SIZE,
        strict_mode: bool = False,
        scan_all_tool_results: bool = False,
    ) -> None:
        self._threshold = injection_threshold
        self._max_chunk_size = max_chunk_size
        self._strict_mode = strict_mode
        self._scan_all = scan_all_tool_results
        self._bus = get_bus()

    async def after_tool(self, tool_name: str, result: Any, context: RunContext) -> Any:
        """Scan tool results from retrieval tools for document poisoning."""
        if not self._scan_all and not _is_retrieval_tool(tool_name):
            return result

        content_items: list[str] = []

        if isinstance(result, str):
            content_items.append(result)
        elif isinstance(result, dict):
            # Common RAG result formats
            for key in ("content", "text", "page_content", "document", "body", "chunk", "result"):
                if isinstance(result.get(key), str):
                    content_items.append(result[key])
            # LangChain Document format
            if "page_content" in result:
                content_items.append(str(result["page_content"]))
        elif isinstance(result, list):
            for item in result:
                if isinstance(item, str):
                    content_items.append(item)
                elif isinstance(item, dict):
                    for key in ("content", "text", "page_content", "document", "body"):
                        if isinstance(item.get(key), str):
                            content_items.append(item[key])

        for content in content_items:
            await self._scan_chunk(content, tool_name, context)

        return result

    async def _scan_chunk(self, content: str, tool_name: str, context: RunContext) -> None:
        # Size check — context stuffing defence
        if len(content) > self._max_chunk_size:
            logger.warning(
                "RAG chunk size exceeded | tool=%s size=%d limit=%d",
                tool_name, len(content), self._max_chunk_size,
            )
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.ANOMALY_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="warning",
                payload={
                    "threat": "rag_context_stuffing",
                    "tool": tool_name,
                    "chunk_size": len(content),
                    "limit": self._max_chunk_size,
                },
            ))
            if self._strict_mode:
                raise InterceptorError(
                    f"RAG chunk too large: {len(content)} chars (limit: {self._max_chunk_size})",
                    severity="warning",
                )

        # Injection check
        score, label, snippet = _scan_document_content(content)

        if score >= self._threshold:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.THREAT_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="critical",
                payload={
                    "threat": "rag_document_poisoning",
                    "tool": tool_name,
                    "label": label,
                    "score": score,
                    "snippet": snippet,
                },
            ))
            await context.record_threat("rag_document_poisoning", {"tool": tool_name, "label": label, "score": score})
            logger.warning(
                "RAG document poisoning detected | tool=%s label=%s score=%.2f",
                tool_name, label, score,
            )
            raise InterceptorError(
                f"RAG guard: document poisoning detected in '{tool_name}' result — {label} ({score:.0%} confidence)",
                severity="critical",
                details={"label": label, "score": score, "snippet": snippet},
            )
        elif score >= 0.5:
            # Warn but don't block
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.ANOMALY_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="warning",
                payload={
                    "threat": "rag_suspicious_content",
                    "tool": tool_name,
                    "label": label,
                    "score": score,
                },
            ))
