# Contributing to AgentWall

Thank you for helping make agentic AI safer! 🛡️

## Quick Setup

```bash
git clone https://github.com/agentwall/agentwall
cd agentwall
pip install -e ".[dev,dashboard,metrics]"
pytest tests/ -v  # should see 56 passed
```

## Project Structure

```
agentwall/
├── agentwall/
│   ├── core/           # Wall, interceptors, event bus, context
│   ├── security/       # Injection, PII, tools, memory, identity
│   ├── reliability/    # Loops, timeouts, budgets, retries
│   ├── observability/  # Tracing, metrics, audit log
│   ├── governance/     # Policies, RBAC, compliance, trust chain
│   ├── integrations/   # LangChain, LangGraph, CrewAI, OpenAI
│   ├── dashboard/      # FastAPI + WebSocket real-time UI
│   └── cli/            # agentwall CLI tool
├── tests/              # 56 tests — keep them green!
├── examples/           # runnable demos
└── policies/           # default YAML policy
```

## Adding a New Interceptor

1. Create `agentwall/<module>/my_interceptor.py`
2. Subclass `Interceptor` and override hooks (`before_llm`, `before_tool`, etc.)
3. Add it to `AgentWall._setup_interceptors()` in `core/wall.py`
4. Write tests in `tests/`

```python
from agentwall.core.interceptor import Interceptor, InterceptorError
from agentwall.core.context import RunContext

class MyInterceptor(Interceptor):
    name = "my_interceptor"
    priority = 50  # lower = runs earlier in chain

    async def before_llm(self, messages: list[dict], ctx: RunContext) -> list[dict]:
        # inspect / modify messages
        return messages

    async def before_tool(self, tool_name: str, args: dict, ctx: RunContext) -> dict:
        if tool_name == "dangerous_tool":
            raise InterceptorError("Not allowed", severity="critical")
        return args
```

## Code Style

```bash
ruff check agentwall/ tests/   # linting
mypy agentwall/ --ignore-missing-imports  # type checking
```

## Community Guidelines
Please follow `CODE_OF_CONDUCT.md` in all discussions, issues, and pull requests.
Use the GitHub issue templates for bug reports and feature requests.

## Submitting a PR

1. Fork → branch (`feature/my-feature`)
2. Write tests first (TDD preferred)
3. Run `pytest tests/ -v` — all must pass
4. Open PR with clear description of the problem solved

## Priority Contribution Areas

- [ ] Memory poisoning — LangChain memory + vector store adapters
- [ ] LLM-based semantic injection detection
- [ ] Agent identity — JWT standard compliance
- [ ] Kubernetes operator
- [ ] Slack / PagerDuty alerting
- [ ] More PII patterns (non-English languages)
- [ ] Performance benchmarks

## Security Vulnerabilities

Please report security issues privately to `security@agentwall.dev`.
Do NOT open public GitHub issues for vulnerabilities.
