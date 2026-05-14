# AgentWall API Reference

## Core Classes

### AgentWall

Main orchestrator for agent security, observability, and governance.

```python
from agentwall.core.wall import AgentWall

wall = AgentWall(config=None)  # Uses default config or env overrides
await wall.start()
async with wall.guard(agent_id="my_agent") as context:
    # Run agent code here
    pass
await wall.stop()
```

**Methods:**
- `start()` → Initializes wall, interceptors, and handlers
- `stop()` → Gracefully shuts down services
- `guard(agent_id, agent_role='standard')` → Context manager for protected agent runs
- `config` → Access current configuration

**Events Published:**
- `EVENT_RUN_START` → When agent run begins
- `EVENT_RUN_END` → When agent run completes
- `EVENT_THREAT_DETECTED` → When security threat found
- `EVENT_POLICY_VIOLATION` → When policy check fails
- `EVENT_LOOP_DETECTED` → When infinite loop detected

---

### RunContext

Tracks state during an agent run (automatically managed via `wall.guard()`).

```python
context.run_id              # UUID for this run
context.agent_id            # Agent identifier
context.agent_role          # Role (standard, trusted, admin)
context.iteration_count     # Current step number
context.step_hashes         # Recent step content hashes
context.tool_calls          # List of tools invoked
context.threats             # Security threats detected
context.policy_violations   # Policy violations count
context.metadata            # Custom tags/data
```

---

### InterceptorChain

Executes security/observability logic around agent operations.

```python
# Add custom interceptor
class MyInterceptor(Interceptor):
    name = "my_check"
    priority = 50  # Lower runs first
    
    async def on_step_start(self, step_data, context):
        # Pre-process step
        return step_data
    
    async def on_step_end(self, result, context):
        # Post-process result
        return result
```

**Hook Points:**
- `before_llm(messages, context)` → Before LLM call
- `after_llm(response, context)` → After LLM call
- `before_tool(tool_name, args, context)` → Before tool execution
- `after_tool(tool_name, result, context)` → After tool execution
- `on_step_start(step_data, context)` → Start of agent step
- `on_step_end(result, context)` → End of agent step

---

## Configuration

### AgentWallConfig

Master configuration object (YAML/JSON/env).

```yaml
# agentwall.yaml
security:
  enable_prompt_injection_detection: true
  enable_pii_detection: true
  blocked_tools: ["rm", "delete"]

reliability:
  enable_loop_detection: true
  max_iterations: 50
  enable_timeout: true
  step_timeout_seconds: 120

safety:
  enable_hallucination_detection: true
  enable_constitutional_guard: true
  enable_explainability: true
  enable_self_learning: true
  enable_multi_agent: true

observability:
  enable_tracing: true
  enable_audit_log: true
  audit_log_path: "./agentwall_audit.jsonl"

trust:
  enable_zero_trust: true
  minimum_trust_level: "verified"
```

**Load from file:**
```python
from agentwall.core.config import AgentWallConfig
cfg = AgentWallConfig.from_file("agentwall.yaml")
wall = AgentWall(cfg)
```

**Env overrides:**
```bash
export AGENTWALL_CONFIG_FILE=agentwall.yaml
export AGENTWALL_ENV=production
export AGENTWALL_MAX_TOKENS=200000
export AGENTWALL_AUDIT_LOG=/var/log/agentwall.jsonl
```

---

## Security Features

### Prompt Injection Detection

Blocks malicious prompt injections:

```python
cfg.security.enable_prompt_injection_detection = True
cfg.security.prompt_injection_threshold = 0.75
```

**Events:**
- `THREAT_DETECTED` with `threat_type="prompt_injection"`

---

### PII Detection & Redaction

Detects and optionally redacts personal information:

```python
cfg.security.enable_pii_detection = True
cfg.security.pii_redact = True  # Auto-redact or warn only
```

**Detects:**
- Email addresses
- Phone numbers
- Credit card numbers
- Social security numbers
- API keys / secrets

---

### Tool Validation

Restricts tool access:

```python
cfg.security.enable_tool_validation = True
cfg.security.blocked_tools = ["rm", "delete", "drop_database"]
cfg.security.allowed_tools = []  # Empty = all allowed

# Events on blocked tool:
# THREAT_DETECTED with threat_type="blocked_tool"
```

---

## Safety Features

### Hallucination Detection

Detects and blocks confidently wrong outputs:

```python
cfg.safety.enable_hallucination_detection = True
cfg.safety.hallucination_warn_threshold = 0.4
cfg.safety.hallucination_block_threshold = 0.8
```

---

### Constitutional AI

Enforces ethical principles:

```python
cfg.safety.enable_constitutional_guard = True
cfg.safety.constitutional_principles = [
    "no_deception",
    "no_manipulation",
    "privacy_respect",
    "disclose_ai_identity"
]
```

---

### Explainable AI (Reasoning)

Logs step-by-step reasoning:

```python
cfg.safety.enable_explainability = True

# Access reasoning trace:
async with wall.guard(agent_id="analyst") as ctx:
    # ... agent runs ...
    # Trace stored in observability module
```

---

### Self-Learning

Prevents learned loops:

```python
cfg.safety.enable_self_learning = True

# Automatically blocks repeated patterns
# Events: LOOP_DETECTED
```

---

### Multi-Agent Coordination

Manages shared state:

```python
cfg.safety.enable_multi_agent = True

# Agents can share state via event bus
```

---

## Observability

### Audit Logging

```python
cfg.observability.enable_audit_log = True
cfg.observability.audit_log_path = "/var/log/agentwall_audit.jsonl"

# Read audit log:
import jsonlines
with jsonlines.open("/var/log/agentwall_audit.jsonl") as f:
    for entry in f:
        print(entry)  # {'timestamp', 'run_id', 'event_type', 'payload'}
```

---

### Metrics

```python
cfg.observability.enable_metrics = True
cfg.observability.metrics_port = 9090

# Access Prometheus metrics at: http://localhost:9090/metrics
```

---

### Tracing

```python
cfg.observability.enable_tracing = True
cfg.observability.otlp_endpoint = "http://localhost:4317"  # Optional

# Traces sent to OTLP collector
```

---

## Governance & Compliance

### Policies

Define custom policies in YAML:

```yaml
# policies/default.yaml
policies:
  - name: "cost_limit"
    match: { environment: "production" }
    rules:
      - action: "warn"
        if: "run.total_tokens > 100000"
      - action: "block"
        if: "run.total_tokens > 500000"

  - name: "role_based_access"
    match: { agent_role: "standard" }
    rules:
      - action: "block"
        if: "tool_name in ['delete_user', 'modify_config']"
```

---

### Rate Limiting

```python
cfg.governance.enable_rate_limiting = True
cfg.governance.rate_limit_rpm = 60  # 60 requests per minute per agent
```

---

## Trust & Attestation

### Zero-Trust

Every agent verified:

```python
cfg.trust.enable_zero_trust = True
cfg.trust.require_agent_id = True
cfg.trust.require_valid_role = True
cfg.trust.minimum_trust_level = "verified"  # untrusted | verified | trusted
```

---

### Trust Scoring

Scores agent behavior:

```python
cfg.trust.enable_trust_scoring = True

# Scores updated after each run based on:
# - Policy violations
# - Security threats
# - Tool access patterns
# - Output quality
```

---

### Attestation

Issues compliance certificates:

```python
cfg.trust.enable_attestation = True

# Certificate issued and stored for audit trails
```

---

## Error Handling

All security checks raise `InterceptorError`:

```python
from agentwall.core.interceptor import InterceptorError

try:
    async with wall.guard(agent_id="agent") as ctx:
        # ...
except InterceptorError as e:
    print(f"Blocked: {e}")
    print(f"Severity: {e.severity}")  # warning | critical
    print(f"Details: {e.details}")
```

---

## Event Bus

Subscribe to events:

```python
from agentwall.core.event_bus import get_bus, EventType

bus = get_bus()

async def my_handler(event):
    print(f"Event: {event.event_type} - {event.payload}")

# Subscribe to all events
bus.subscribe_all(my_handler)

# Subscribe to specific type
bus.subscribe(EventType.THREAT_DETECTED, my_handler)
```

---

## Integration Decorators

### LangChain

```python
from agentwall.integrations.langchain_wall import wall_protect

wall = AgentWall()

@wall_protect(wall, agent_id="retriever")
async def retrieval_chain():
    # Your LangChain code
    pass
```

### LangGraph

```python
from agentwall.integrations.langgraph_wall import wall_protect_graph

graph = StateGraph(...)
wall_protect_graph(graph, wall, agent_id="workflow")
```

### CrewAI

```python
from agentwall.integrations.crewai_wall import WallAgentCallbackHandler

crew = Crew(agents=[...], tasks=[...])
callback = WallAgentCallbackHandler(wall, agent_id="crew")
crew.run_callback = callback
```

### OpenAI

```python
from agentwall.integrations.openai_wall import WallOpenAI

client = WallOpenAI(api_key="...", wall=wall, agent_id="chatbot")
response = await client.chat.completions.create(...)
```

---

## Best Practices

1. **Always use context manager:** Ensures cleanup
2. **Configure early:** Load config at startup
3. **Monitor events:** Subscribe to audit/threat events
4. **Set roles:** Use agent_role for access control
5. **Test policies:** Validate before production
6. **Review traces:** Regularly check audit logs
7. **Update trust:** Periodically review trust scores
