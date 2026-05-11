# 🛡️ AgentWall

**The Security, Observability & Governance Wall for Agentic AI**

[![CI](https://github.com/agentwall/agentwall/actions/workflows/ci.yml/badge.svg)](https://github.com/agentwall/agentwall/actions)
[![PyPI](https://img.shields.io/pypi/v/agentwall)](https://pypi.org/project/agentwall)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://python.org)

> **88% of organizations reported AI agent security incidents in 2026.**  
> AgentWall is the open-source middleware that stops them.

AgentWall sits between your AI agents and the world — detecting prompt injections, redacting PII, preventing infinite loops, enforcing policies, and streaming every event to a real-time dashboard. **Zero changes to your agent code.**

---

## The Problem

| Bottleneck | Real-World Impact |
|---|---|
| **Prompt Injection** | Agent tricked into deleting databases, exfiltrating secrets |
| **Indirect Injection** | Malicious content in tool outputs hijacks agent goals |
| **PII Leakage** | GDPR/HIPAA violations when agents process sensitive data |
| **Infinite Loops** | Runaway agents consume $1000s before anyone notices |
| **Tool Abuse** | Over-permissioned agents write files, send emails, drop tables |
| **No Observability** | Only 31% of orgs can tell if their agent is working or failing |
| **No Governance** | 45.6% of teams use shared API keys — zero agent identity |
| **Cost Blowouts** | One bad edge case triggers 50× token usage in retry storms |

**AgentWall solves all of these. In one package.**

---

## Quick Start

```bash
pip install agentwall[dashboard]
```

```python
from agentwall import AgentWall, AgentWallConfig

wall = AgentWall()
await wall.start()  # starts real-time dashboard on :8765

async with wall.guard(agent_id="my-agent") as ctx:
    # Your existing agent code — completely unchanged
    result = await my_langchain_agent.invoke({"input": user_query})
```

Open `http://localhost:8765` → real-time event stream, threat alerts, metrics.

---

## Features

### 🔐 Security
- **Prompt Injection Detection** — 14 regex patterns covering role overrides, DAN jailbreaks, goal hijacking, prompt extraction (OWASP ASI01)
- **Indirect Injection Scanning** — scans every tool output for injected instructions before the agent sees them
- **PII Detection & Redaction** — SSN, credit cards, emails, phone numbers, API keys, AWS secrets, IBAN, DOB, medical records — auto-redacted (GDPR Art.4 / HIPAA Safe Harbor)
- **Tool Call Validation** — allowlist/blocklist, argument scanning (path traversal, command injection, SQL injection, XSS), per-tool call frequency limits
- **Behavioral Anomaly Detection** — latency spikes, token surges, excessive tool invocations

### ⚡ Reliability
- **Loop Detection** — hard iteration cap + content-hash similarity detection catches semantic loops
- **Execution Timeouts** — per-step and total-run timeout with clean error propagation
- **Budget Guard** — token and USD cost budgets with 80% early warnings, supports 10+ model families
- **Retry Storm Prevention** — exponential backoff enforcer, max-retry cap per operation

### 👁️ Observability
- **Distributed Tracing** — built-in lightweight tracer + OpenTelemetry export (OTLP/gRPC)
- **Prometheus Metrics** — agent runs, threats, tool calls, tokens, cost, policy violations
- **Tamper-Evident Audit Log** — JSONL with SHA-256 chain hashing for forensic integrity
- **Real-Time Dashboard** — WebSocket-streamed event feed, stats sidebar, event inspector

### ⚖️ Governance
- **Policy-as-Code** — YAML policies: allow/deny/warn/rate-count rules per tool and event type
- **RBAC** — 4 built-in roles (admin, standard, restricted, readonly), tool-category permissions
- **Rate Limiting** — per-run LLM call limits and per-tool invocation limits
- **Compliance Checks** — GDPR and HIPAA signal detection with audit trail

---

## Framework Integrations

### LangChain
```python
from agentwall.integrations import AgentWallCallbackHandler

handler = AgentWallCallbackHandler(wall)
result = await chain.ainvoke(input, config={"callbacks": [handler]})
```

### LangGraph
```python
from agentwall.integrations import guarded_node, LangGraphWall

@guarded_node(wall, node_name="research")
async def research_node(state: dict) -> dict:
    ...

# Or wrap the entire graph:
protected = LangGraphWall(wall).wrap(compiled_graph)
result = await protected.ainvoke(input, agent_id="my-graph")
```

### CrewAI
```python
from agentwall.integrations import guarded_tool, CrewAIWall

@guarded_tool(wall)
def search_web(query: str) -> str: ...

protected_crew = CrewAIWall(wall).wrap(crew)
result = protected_crew.kickoff(inputs={"topic": "AI security"})
```

### OpenAI
```python
from agentwall.integrations import GuardedOpenAI
import openai

client = GuardedOpenAI(openai.AsyncOpenAI(), wall)
response = await client.chat.completions.create(model="gpt-4o", messages=[...])
```

---

## CLI

```bash
# Initialize config and policy files
agentwall init --output ./my-project

# Start standalone dashboard
agentwall dashboard --port 8765

# Scan a prompt for threats (offline)
agentwall scan --file my_prompt.txt --redact

# Verify audit log integrity
agentwall audit agentwall_audit.jsonl
```

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        Your Agent Code                       │
│          (LangChain / LangGraph / CrewAI / OpenAI)          │
└───────────────────────────┬─────────────────────────────────┘
                            │  messages, tool calls, responses
┌───────────────────────────▼─────────────────────────────────┐
│                    AgentWall Interceptor Chain               │
│  ┌──────────┐ ┌──────┐ ┌──────────┐ ┌─────────┐ ┌───────┐ │
│  │ Injection│ │  PII │ │   Tool   │ │  Loop   │ │Budget │ │
│  │ Detector │ │Detect│ │Validator │ │Detector │ │ Guard │ │
│  └──────────┘ └──────┘ └──────────┘ └─────────┘ └───────┘ │
│  ┌──────────────────────┐ ┌───────────────────────────────┐ │
│  │    Policy Engine     │ │     Tracing + Audit Log       │ │
│  └──────────────────────┘ └───────────────────────────────┘ │
└──────────────────────┬──────────────────────────────────────┘
                       │  events (async, non-blocking)
         ┌─────────────▼──────────────┐
         │      Event Bus             │
         │  ┌──────────┐ ┌─────────┐ │
         │  │ Audit Log│ │Metrics  │ │
         │  └──────────┘ └─────────┘ │
         │  ┌─────────────────────┐  │
         │  │  Dashboard (WS)     │  │
         │  └─────────────────────┘  │
         └────────────────────────────┘
```

---

## Roadmap

- [ ] Memory poisoning detection
- [ ] Agent identity tokens (per-agent JWT)
- [ ] Multi-agent trust propagation
- [ ] LLM-based semantic injection detection (fine-tuned model)
- [ ] Kubernetes operator for production deployment
- [ ] SOC2 Type II compliance report generation
- [ ] Slack / PagerDuty alerting integrations
- [ ] AgentWall Cloud (managed SaaS)

---

## Contributing

We welcome contributions! See [CONTRIBUTING.md](CONTRIBUTING.md).

```bash
git clone https://github.com/agentwall/agentwall
pip install -e ".[dev,dashboard,metrics]"
pytest tests/ -v
```

---

## License

Apache 2.0 — free for commercial use. See [LICENSE](LICENSE).

---

*Built to solve real production problems in agentic AI. OWASP Top 10 for Agentic Applications 2026 compliant.*
