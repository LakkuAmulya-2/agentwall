"""
Role-Based Access Control (RBAC) for agent actions.

Roles: admin | standard | restricted | readonly
Each role has a set of allowed tool categories.
"""
from __future__ import annotations

from dataclasses import dataclass, field

# Tool categories by name prefix / membership
_TOOL_CATEGORIES: dict[str, list[str]] = {
    "filesystem": ["read_file", "write_file", "delete_file", "list_files", "file_write", "file_read"],
    "shell": ["bash", "shell", "exec", "run_command", "execute_code"],
    "network": ["http_request", "web_request", "fetch_url", "web_search", "browse"],
    "database": ["sql_query", "database_query", "db_execute", "db_read"],
    "communication": ["send_email", "send_message", "post_webhook", "slack", "notify"],
    "memory": ["store_memory", "retrieve_memory", "delete_memory"],
    "code": ["run_code", "execute_python", "execute_js"],
}

_ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {"filesystem", "shell", "network", "database", "communication", "memory", "code"},
    "standard": {"filesystem", "network", "database", "memory"},
    "restricted": {"network", "memory"},
    "readonly": set(),
}


def get_tool_category(tool_name: str) -> str | None:
    name_lower = tool_name.lower()
    for cat, tools in _TOOL_CATEGORIES.items():
        if name_lower in tools or any(t in name_lower for t in tools):
            return cat
    return None


def is_tool_allowed(tool_name: str, role: str) -> bool:
    allowed_cats = _ROLE_PERMISSIONS.get(role, set())
    category = get_tool_category(tool_name)
    if category is None:
        return True  # unknown tools allowed by default (validator will catch bad args)
    return category in allowed_cats


@dataclass
class ACLConfig:
    roles: dict[str, set[str]] = field(default_factory=lambda: dict(_ROLE_PERMISSIONS))
    default_role: str = "standard"

    def check(self, tool_name: str, role: str) -> bool:
        allowed_cats = self.roles.get(role, set())
        category = get_tool_category(tool_name)
        if category is None:
            return True
        return category in allowed_cats
