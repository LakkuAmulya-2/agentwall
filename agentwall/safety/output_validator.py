"""
Output Validator — validates LLM and tool outputs before they reach downstream steps.

Covers:
1. JSON Schema enforcement (structured outputs)
2. Output length / format guards
3. Forbidden content patterns in outputs
4. Response consistency checks
5. Output policy assertions

Research: Schema drift is a top cause of broken automations in agentic pipelines.
Every output must be machine-parseable before data moves on (McKinsey 2026).
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.safety.output_validator")


@dataclass
class OutputPolicy:
    """
    Declarative policy for validating LLM/tool outputs.

    Example::
        policy = OutputPolicy(
            max_length=5000,
            must_be_json=True,
            json_schema={"type": "object", "required": ["answer"]},
            forbidden_patterns=[r"(?i)\\b(lawsuit|legal liability)\\b"],
        )
    """
    max_length: int = 50_000
    min_length: int = 0
    must_be_json: bool = False
    json_schema: dict | None = None          # JSON Schema dict for validation
    forbidden_patterns: list[str] = field(default_factory=list)
    required_fields: list[str] = field(default_factory=list)   # for JSON outputs
    allowed_languages: list[str] = field(default_factory=list) # ISO 639-1 codes; [] = any
    name: str = "default"

    def __post_init__(self) -> None:
        self._compiled = [re.compile(p) for p in self.forbidden_patterns]

    def validate(self, text: str) -> list[str]:
        """Return list of violation descriptions; empty = clean."""
        violations = []

        # Length
        if len(text) > self.max_length:
            violations.append(f"Output too long: {len(text)} > {self.max_length} chars")
        if len(text) < self.min_length:
            violations.append(f"Output too short: {len(text)} < {self.min_length} chars")

        # JSON enforcement
        if self.must_be_json:
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as e:
                violations.append(f"Expected JSON output but got invalid JSON: {e}")
                return violations  # No point checking schema if not valid JSON

            # Required fields
            if self.required_fields and isinstance(parsed, dict):
                missing = [f for f in self.required_fields if f not in parsed]
                if missing:
                    violations.append(f"Missing required fields in JSON output: {missing}")

            # JSON Schema (basic subset — type/required/properties)
            if self.json_schema:
                schema_violations = _validate_json_schema(parsed, self.json_schema)
                violations.extend(schema_violations)

        # Forbidden patterns
        for pattern in self._compiled:
            if pattern.search(text):
                violations.append(f"Forbidden pattern matched: {pattern.pattern[:60]}")

        return violations


def _validate_json_schema(data: Any, schema: dict[str, Any], path: str = "") -> list[str]:
    """Lightweight JSON Schema validator (subset: type, required, properties, enum)."""
    violations = []
    expected_type = schema.get("type")

    _type_map: dict[str, type | tuple[type, ...]] = {
        "object": dict,
        "array": list,
        "string": str,
        "number": (int, float),
        "integer": int,
        "boolean": bool,
        "null": type(None),
    }

    if isinstance(expected_type, str) and expected_type in _type_map:
        if not isinstance(data, _type_map[expected_type]):
            violations.append(
                f"{path or 'root'}: expected type {expected_type}, got {type(data).__name__}"
            )
            return violations

    if schema.get("required") and isinstance(data, dict):
        for field_name in schema["required"]:
            if field_name not in data:
                violations.append(f"{path or 'root'}: missing required property '{field_name}'")

    if schema.get("properties") and isinstance(data, dict):
        for prop, prop_schema in schema["properties"].items():
            if prop in data:
                child_path = f"{path}.{prop}" if path else prop
                violations.extend(_validate_json_schema(data[prop], prop_schema, child_path))

    if "enum" in schema and data not in schema["enum"]:
        violations.append(f"{path or 'root'}: value {data!r} not in enum {schema['enum']}")

    if "minLength" in schema and isinstance(data, str) and len(data) < schema["minLength"]:
        violations.append(f"{path}: string too short ({len(data)} < {schema['minLength']})")

    if "maxLength" in schema and isinstance(data, str) and len(data) > schema["maxLength"]:
        violations.append(f"{path}: string too long ({len(data)} > {schema['maxLength']})")

    return violations


def _extract_text(response: Any) -> str:
    """Extract text content from various response formats."""
    if isinstance(response, str):
        return response
    if isinstance(response, dict):
        # OpenAI format
        choices = response.get("choices", [])
        if choices:
            msg = choices[0].get("message", {})
            return msg.get("content", "") or ""
        return response.get("content", "") or str(response)
    # LangChain / Anthropic SDK objects
    if hasattr(response, "content"):
        c = response.content
        if isinstance(c, str):
            return c
        if isinstance(c, list):
            return " ".join(b.get("text", "") if isinstance(b, dict) else str(b) for b in c)
    # OpenAI SDK object with choices attribute (list or class with choices list)
    choices = getattr(response, "choices", None)
    if choices is not None:
        # Handle both list and class-with-choices-list patterns
        choices_list = choices if isinstance(choices, (list, tuple)) else getattr(choices, "choices", [])
        if choices_list:
            first = choices_list[0]
            msg = getattr(first, "message", None)
            if msg is not None:
                content = getattr(msg, "content", None)
                if content:
                    return content
    if hasattr(response, "text"):
        return response.text or ""
    return str(response)


class OutputValidatorInterceptor(Interceptor):
    """
    Intercepts LLM responses and tool outputs, validates against policy.
    Blocks downstream processing on violation.
    """
    name = "output_validator"
    priority = 55

    def __init__(
        self,
        policies: OutputPolicy | list[OutputPolicy] | None = None,
    ) -> None:
        if policies is None:
            self._policies = [OutputPolicy()]
        elif isinstance(policies, OutputPolicy):
            self._policies = [policies]
        else:
            self._policies = policies
        self._bus = get_bus()

    def add_policy(self, policy: OutputPolicy) -> None:
        self._policies.append(policy)

    async def after_llm(self, response: Any, context: RunContext) -> Any:
        text = _extract_text(response)
        await self._validate(text, "llm_response", context)
        return response

    async def after_tool(self, tool_name: str, result: Any, context: RunContext) -> Any:
        text = str(result) if not isinstance(result, str) else result
        await self._validate(text, f"tool:{tool_name}", context)
        return result

    async def _validate(self, text: str, source: str, context: RunContext) -> None:
        all_violations: list[dict] = []
        for policy in self._policies:
            violations = policy.validate(text)
            if violations:
                all_violations.append({"policy": policy.name, "violations": violations})

        if all_violations:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.THREAT_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="warning",
                payload={"threat": "output_policy_violation", "source": source, "details": all_violations},
            ))
            first = all_violations[0]["violations"][0]
            logger.warning("Output violation | source=%s run=%s: %s", source, context.run_id[:8], first)
            raise InterceptorError(
                f"Output from '{source}' violates policy: {first}",
                severity="warning",
                details={"violations": all_violations},
            )
