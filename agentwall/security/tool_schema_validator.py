"""
Tool Schema Validator — JSON Schema validation for tool arguments.

Validates tool call arguments against declared JSON Schemas to prevent:
- Type confusion attacks (passing wrong types to crash sandboxes)
- Parameter injection beyond declared schema
- Oversized inputs that cause DoS
- Required-field bypass attempts

OWASP Top 10 LLM: LLM07 — Insecure Plugin Design
"""
from __future__ import annotations

import json
import logging
from typing import Any

from agentwall.core.context import RunContext
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus
from agentwall.core.interceptor import Interceptor, InterceptorError

logger = logging.getLogger("agentwall.security.tool_schema_validator")


def _validate_against_schema(args: dict, schema: dict) -> list[str]:
    """
    Lightweight JSON Schema validation (subset: type, required, properties,
    maxLength, minimum, maximum, enum, additionalProperties).

    Returns list of validation error messages (empty = valid).
    """
    errors: list[str] = []

    schema_type = schema.get("type")
    if schema_type and schema_type != "object":
        errors.append(f"Top-level schema must be type=object, got {schema_type}")
        return errors

    # Required fields
    required = schema.get("required", [])
    for field in required:
        if field not in args:
            errors.append(f"Missing required field: '{field}'")

    # Additional properties check
    properties = schema.get("properties", {})
    if schema.get("additionalProperties") is False:
        extra = set(args.keys()) - set(properties.keys())
        if extra:
            errors.append(f"Additional properties not allowed: {extra}")

    # Property-level validation
    for prop_name, prop_schema in properties.items():
        if prop_name not in args:
            continue
        value = args[prop_name]
        prop_errors = _validate_value(prop_name, value, prop_schema)
        errors.extend(prop_errors)

    return errors


def _validate_value(name: str, value: Any, schema: dict) -> list[str]:
    """Validate a single value against its property schema."""
    errors: list[str] = []

    expected_type = schema.get("type")
    if expected_type:
        type_map = {
            "string": str,
            "integer": int,
            "number": (int, float),
            "boolean": bool,
            "array": list,
            "object": dict,
            "null": type(None),
        }
        expected = type_map.get(expected_type)
        if expected and not isinstance(value, expected):
            errors.append(f"Field '{name}': expected type {expected_type}, got {type(value).__name__}")

    if isinstance(value, str):
        max_len = schema.get("maxLength")
        if max_len is not None and len(value) > max_len:
            errors.append(f"Field '{name}': length {len(value)} exceeds maxLength {max_len}")
        min_len = schema.get("minLength")
        if min_len is not None and len(value) < min_len:
            errors.append(f"Field '{name}': length {len(value)} below minLength {min_len}")
        pattern = schema.get("pattern")
        if pattern:
            import re
            if not re.search(pattern, value):
                errors.append(f"Field '{name}': value does not match pattern '{pattern}'")

    if isinstance(value, (int, float)):
        minimum = schema.get("minimum")
        if minimum is not None and value < minimum:
            errors.append(f"Field '{name}': value {value} below minimum {minimum}")
        maximum = schema.get("maximum")
        if maximum is not None and value > maximum:
            errors.append(f"Field '{name}': value {value} exceeds maximum {maximum}")

    enum = schema.get("enum")
    if enum is not None and value not in enum:
        errors.append(f"Field '{name}': value {value!r} not in enum {enum}")

    if isinstance(value, list):
        max_items = schema.get("maxItems")
        if max_items is not None and len(value) > max_items:
            errors.append(f"Field '{name}': array length {len(value)} exceeds maxItems {max_items}")
        items_schema = schema.get("items")
        if items_schema:
            for i, item in enumerate(value):
                item_errors = _validate_value(f"{name}[{i}]", item, items_schema)
                errors.extend(item_errors)

    if isinstance(value, dict):
        nested_errors = _validate_against_schema(value, schema)
        errors.extend(nested_errors)

    return errors


class ToolSchemaValidator(Interceptor):
    """
    Validates tool arguments against registered JSON Schemas.

    Usage::

        validator = ToolSchemaValidator()
        validator.register_schema("web_search", {
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string", "maxLength": 500},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 20},
            },
            "additionalProperties": False,
        })
        wall.add_interceptor(validator)
    """

    name = "tool_schema_validator"
    priority = 16  # After injection/PII checks, before policy engine

    def __init__(self, schemas: dict[str, dict] | None = None) -> None:
        self._schemas: dict[str, dict] = schemas or {}
        self._bus = get_bus()

    def register_schema(self, tool_name: str, schema: dict) -> "ToolSchemaValidator":
        """Register a JSON Schema for a tool. Returns self for chaining."""
        self._schemas[tool_name.lower()] = schema
        return self

    def register_schemas(self, schemas: dict[str, dict]) -> "ToolSchemaValidator":
        """Bulk-register tool schemas."""
        for name, schema in schemas.items():
            self.register_schema(name, schema)
        return self

    async def before_tool(self, tool_name: str, args: dict, context: RunContext) -> dict:
        schema = self._schemas.get(tool_name.lower())
        if schema is None:
            return args  # No schema registered — pass through

        errors = _validate_against_schema(args, schema)
        if errors:
            await self._bus.publish(AgentWallEvent(
                event_type=EventType.THREAT_DETECTED,
                agent_id=context.agent_id,
                run_id=context.run_id,
                severity="warning",
                payload={
                    "threat": "tool_schema_violation",
                    "tool": tool_name,
                    "errors": errors,
                },
            ))
            logger.warning(
                "Tool schema violation | tool=%s errors=%s",
                tool_name, errors[:3],
            )
            raise InterceptorError(
                f"Tool '{tool_name}' argument schema violation: {'; '.join(errors[:3])}",
                severity="warning",
                details={"tool": tool_name, "errors": errors},
            )

        return args
