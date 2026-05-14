# AgentWall Architecture

## System Overview

```
┌─────────────────────────────────────────────────────────────┐
│                      Agent Applications                     │
│  (LangChain, CrewAI, LangGraph, Custom, etc.)              │
└────────────────┬────────────────────────────────────────────┘
                 │
                 ↓
┌─────────────────────────────────────────────────────────────┐
│                    Interceptor Chain                        │
│  ┌──────────────────────────────────────────────────────┐  │
│  │ Priority 10: Anti-Injection / Secrets Scanner       │  │
│  │ Priority 20: PII Detection                          │  │
│  │ Priority 30: Loop Detection                         │  │
│  │ Priority 40: Tool Validator                         │  │
│  │ Priority 50: Rate Limiter / Policy Engine           │  │
│  │ Priority 60: Timeout & Budget Guard                 │  │
│  │ Priority 70: Context Guard                          │  │
│  │ Priority 80: Output Validator                       │  │
│  │ Priority 90: Tracing / Audit                        │  │
│  │ Priority 100: Reasoning Tracer (Explainability)     │  │
│  │ Priority 101: Loop Learner (Self-Learning)          │  │
│  │ Priority 102: Multi-Agent Coordinator               │  │
│  └──────────────────────────────────────────────────────┘  │
└─────────────┬──────────────────────────────────────────────┘
              │
              ↓ (Run context through chain)
      ┌───────────────────┐
      │  Agent Execution  │
      │  (LLM + Tools)    │
      └───────────────────┘
              │
              ↓
┌─────────────────────────────────────────────────────────────┐
│                   Event Bus (Async)                         │
│  ┌──────────────────────────────────────────────────────┐  │
│  │ Publishes: THREAT_DETECTED, POLICY_VIOLATION, etc.  │  │
│  │ Subscribers: Audit Log, Metrics, Dashboard, etc.    │  │
│  └──────────────────────────────────────────────────────┘  │
└────────┬─────────────────┬──────────────┬──────────────────┘
         │                 │              │
         ↓                 ↓              ↓
    ┌────────────┐  ┌─────────────┐  ┌──────────┐
    │ Audit Log  │  │  Metrics    │  │ Dashboard│
    │(JSONL File)│  │(Prometheus) │  │(Web UI)  │
    └────────────┘  └─────────────┘  └──────────┘
```

---

## Core Modules

### 1. **core/wall.py** - Main Orchestrator
- Initializes all interceptors
- Manages run lifecycle
- Provides `guard()` context manager
- Coordinates with event bus and handlers

### 2. **core/config.py** - Configuration Management
- Dataclass-based configuration
- YAML/JSON loading
- Environment variable overrides
- Type-safe config validation

### 3. **core/context.py** - Run Context
- Tracks per-run state
- Thread-local storage for async context
- Metadata and history tracking
- Iteration and tool call counting

### 4. **core/interceptor.py** - Chain of Responsibility
- Base `Interceptor` class
- `InterceptorChain` for sequencing
- Error handling and logging
- Hook points for all agent operations

### 5. **core/event_bus.py** - Pub/Sub System
- Async event publishing
- Typed subscribers
- Event filtering
- Handler lifecycle management

---

## Security Layers (Priority 10-50)

### Anti-Injection (Priority 10)
- **Module:** `security/prompt_injection.py`
- Detects prompt injection patterns
- Uses confidence scoring
- Configurable threshold

### PII Detection (Priority 20)
- **Module:** `security/pii_detector.py`
- Regex + ML-based detection
- Optional redaction
- PII type classification

### Loop Detection (Priority 30)
- **Module:** `reliability/loop_detector.py`
- Content-hash similarity
- Hard iteration cap
- Learning-based prevention

### Tool Validation (Priority 40)
- **Module:** `security/tool_validator.py`
- Whitelist/blacklist enforcement
- Role-based access control
- Tool argument validation

### Rate Limiting & Policies (Priority 50)
- **Module:** `governance/policy_engine.py`
- YAML-based policy matching
- Rate limiting per agent
- Compliance checks

---

## Safety Layers (Priority 60-90)

### Reliability Guards (Priority 60)
- **Modules:** `reliability/*.py`
- Timeout guard (step-level)
- Budget guard (token counting)
- Retry guard (exponential backoff)
- Context guard (isolation)

### Output Validation (Priority 80)
- **Module:** `safety/output_validator.py`
- Schema validation
- Length constraints
- Content filtering

### Hallucination Detection (Priority 85)
- **Module:** `safety/hallucination_detector.py`
- Confidence scoring
- Fact checking
- Configurable thresholds

### Constitutional AI (Priority 87)
- **Module:** `safety/constitutional_guard.py`
- Principle-based checks
- LLM-based evaluation
- Bias detection

### Secret Scanner (Priority 88)
- **Module:** `safety/secret_scanner.py`
- Detects API keys, passwords, tokens
- Blocks or warns
- Pattern database

---

## Advanced Features (Priority 100+)

### Reasoning Tracer (Priority 100)
- **Module:** `explainability/reasoning_tracer.py`
- Logs every step with reasoning
- Low-confidence detection
- Learning from mistakes

### Loop Learner (Priority 101)
- **Module:** `learning/loop_learner.py`
- Pattern-based learning
- Prevents repeated actions
- Adapts to agent behavior

### Multi-Agent Coordinator (Priority 102)
- **Module:** `coordination/multi_agent.py`
- Shared state management
- Message passing
- Deadlock detection

---

## Observability (Priority 90+)

### Tracing
- **Module:** `observability/tracer.py`
- OTEL-compatible tracing
- Full request/response capture
- Latency tracking

### Audit Logging
- **Module:** `observability/audit_log.py`
- JSONL format
- Immutable records
- Compliance ready

### Metrics
- **Module:** `observability/metrics.py`
- Prometheus format
- Counters, gauges, histograms
- Custom metrics support

### Watermarking
- **Module:** `observability/watermark.py`
- Output watermarking
- Tamper detection
- Compliance proof

### Provenance
- **Module:** `observability/provenance.py`
- Request origin tracking
- Data lineage
- Audit trails

---

## Trust & Governance

### Zero-Trust Architecture
- **Module:** `trust/zero_trust.py`
- Agent identity verification
- Role validation
- Permission checks per operation

### Trust Scoring
- **Module:** `trust/trust_score.py`
- Behavioral scoring
- Policy violation impact
- Dynamic adjustment

### Attestation
- **Module:** `trust/attestation.py`
- Compliance certificates
- Run validation
- Cryptographic signing

### ACL & Compliance
- **Modules:** `governance/acl.py`, `governance/compliance.py`
- Role-based access control
- Compliance standards (GDPR, HIPAA)
- Policy enforcement

---

## Integration Points

### LangChain Integration
- Callback handlers for chain operations
- Decorator-based protection
- Tool tracking

### LangGraph Integration
- Graph-level wrapping
- State validation
- Node protection

### CrewAI Integration
- Agent callback integration
- Task monitoring
- Role-based enforcement

### OpenAI Integration
- Client-level wrapping
- Request/response tracking
- Token counting

---

## Request Flow Example

```
1. Agent calls wall.guard(agent_id="analyzer")
   └─ Context created with run_id, agent_id, role

2. Agent performs LLM call with messages
   └─ before_llm() hook runs through chain:
      • Prompt injection check
      • PII detection
      • Policy matching
   └─ LLM called
   └─ after_llm() hook runs:
      • Hallucination detection
      • Constitutional checks
      • Secret scanning

3. Agent calls a tool
   └─ before_tool() hook:
      • Tool validation (whitelist/blacklist)
      • Role-based access check
      • Rate limiting
   └─ Tool executes
   └─ after_tool() hook:
      • Output validation
      • PII redaction
      • Tracing

4. Step completes
   └─ on_step_end() hook:
      • Iteration counting
      • Loop detection
      • Reasoning logging
      • Learning updates

5. Run completes
   └─ Context persisted
   └─ Audit log written
   └─ Metrics updated
   └─ Events published to dashboard
   └─ Trust score updated
```

---

## Data Flow

### Configuration Flow
```
YAML File → Config.from_file() → AgentWallConfig → AgentWall.__init__() → Interceptors initialized
     ↑
Env overrides applied
```

### Event Flow
```
Interceptor publishes event → Event Bus → Handlers (Audit, Metrics, Dashboard) → Storage
```

### Context Flow
```
guard() creates context → thread_local storage → available to all hooks → context persists per-run
```

---

## Concurrency & Async

- **Event Loop:** asyncio-based, production-grade
- **Locks:** Per-agent mutual exclusion in multi-agent coordinator
- **Task Tracking:** Per-run isolation via RunContext
- **Timeout Handling:** asyncio.wait_for with cleanup

---

## Error Handling Strategy

1. **Interceptor Errors** → `InterceptorError` raised, run aborted
2. **Handler Errors** → Logged, don't block chain
3. **Config Errors** → Caught at init, sensible defaults
4. **Event Bus Errors** → Async, don't block observers

---

## Security Model

- **Defense in Depth:** Multiple layers of checks
- **Fail Secure:** Default to blocking when uncertain
- **Auditability:** Every decision logged
- **Zero-Trust:** Trust no agent by default
- **Attestation:** Cryptographic proof of compliance

---

## Performance Characteristics

- **Interceptor Chain:** O(n) where n = number of interceptors (typically 15-20)
- **Policy Matching:** O(m log m) where m = number of policies (usually < 50)
- **Async Overhead:** Minimal, designed for production
- **Memory:** ~100KB per active run context
- **Throughput:** >1000 runs/sec on single machine

---

## Extensibility

1. **Custom Interceptors:** Inherit from `Interceptor` base class
2. **Custom Policies:** YAML-based policy definitions
3. **Custom Handlers:** Subscribe to event bus
4. **Custom Integrations:** Use decorator or context manager pattern
