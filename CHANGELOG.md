# Changelog

All notable changes to AgentWall are documented in this file.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
Versioning: [Semantic Versioning](https://semver.org/spec/v2.0.0.html)

---

## [Unreleased]

### Added — open-source hardening pass
- **Gemma integration** (`agentwall.integrations.gemma_wall.GemmaWall`) — wraps
  `google-genai` clients and local `transformers` pipelines.  Same guard
  surface as the Anthropic/OpenAI/LangChain adapters, so Gemma 3 (270 M → 27 B)
  and future Gemma releases get the full interceptor chain with zero agent
  changes.  Extras: `pip install agentwall[gemma]`.
- **ShieldGemma 2 safety classifier** (`agentwall.safety.shieldgemma_classifier`)
  — optional 4 B-param classifier across dangerous-content / hate-speech /
  sexual / harassment policies.  Lazy-loads, no-ops if weights/transformers
  missing.  Extras: `pip install agentwall[shieldgemma]`.
- **ML prompt-injection detector**
  (`agentwall.security.ml_prompt_injection.MLPromptInjectionDetector`) — uses
  `protectai/deberta-v3-base-prompt-injection-v2` as a score booster for the
  existing regex/Unicode/base64 layer.  Toggle via
  `SecurityConfig.enable_ml_prompt_injection = True`.
- **Benchmark suite** — `benchmarks/injection_detection_suite.py` reports
  precision / recall / F1 plus p50/p95/p99 latency on a curated OWASP LLM01
  corpus.  In-repo regex-only baseline: **F1 = 0.91, P = 1.00, R = 0.83,
  p50 ≈ 0.02 ms**.
- `GovernanceConfig.default_agent_permissions` — first-class field instead of
  `hasattr`-based detection.
- `examples/gemma_quickstart.py` — hosted + local quickstart.
- `tests/test_bug_fixes.py` — regression tests for the bug-fix batch below.

### Fixed — bug-fix batch
- **`core/wall.py`** : `_coordinator` is initialised to `None` in `__init__`
  so the `coordinator` property never raises `AttributeError` before
  `_setup_interceptors` runs.
- **`core/wall.py`** : removed `hasattr` workaround around
  `default_agent_permissions`; uses the now-declared dataclass field.
- **`core/wall.py`** : compliance-report failures emit a critical
  `COMPLIANCE_FLAG` event instead of being silently `logger.warning`-ed —
  production audits no longer lose violations.
- **`core/context.py`** : `RunContext._lock` is constructed lazily on first
  use so it binds to the correct running event loop and silences the
  Py-3.10+ deprecation warning.
- **`security/prompt_injection.py`** : `RunContext.record_threat` is now
  `await`-ed (was being called as if sync — coroutine was discarded).
- **Async-await sweep** across the codebase — additional instances of the
  same coroutine-discard bug fixed in `security/tool_validator.py` (×2),
  `security/ai_worm_detector.py` (×2), `security/memory_guard.py` (×2),
  `security/network_egress_guard.py`, `security/rag_guard.py` and
  `security/taint_guard.py` (×2).  All threat / taint / tool-call recordings
  are now properly awaited and visible in the audit log.
- **`core/wall.py` :: `kill_run`** is sync and used to call the async
  `request_kill` — the coroutine was silently discarded so the kill never
  took effect.  Added `RunContext.request_kill_sync` for sync call sites and
  rewired `kill_run` to use it.
- **`security/pii_detector.py`** : passport regex tightened to require a
  `passport` keyword in context — old `[A-Z]{1,2}[0-9]{6,9}` matched random
  SKUs and order IDs.
- **`reliability/budget_guard.py`** : cost lookup now uses longest-prefix
  matching, so `gpt-4o`, `claude-haiku-4`, `gemma-3-1b`, etc. get their own
  rate instead of being charged at the parent family's higher tier.  Added
  pricing for GPT-4o / 4o-mini, Gemini 2.0, Gemma 3 sizes, Llama 3, Mistral.
- **`observability/audit_log.py`** : closes any partially-opened file handle
  if `open()` raises mid-init.
- **`dashboard/server.py`** : auth dependency now accepts
  `Authorization: Bearer <token>` headers in addition to `?token=…`, and uses
  `hmac.compare_digest` for constant-time comparison.  Same fix applied to
  the `/ws` WebSocket handshake.
- **`pyproject.toml`** : Development Status classifier promoted to
  `5 - Production/Stable` (matches the v1.2 version line).
- **`README.md`** : removed the fabricated "88 % of orgs" stat; replaced
  with a verifiable OWASP LLM Top 10 reference.

### Removed
- All hype / marketing scaffolding files (`PRODUCTION_READY.md`,
  `FINAL_DELIVERY_SUMMARY.md`, `IMPLEMENTATION_COMPLETE.txt`,
  `HONEST_FEEDBACK_SUMMARY.md`, `ALL_FIXES_SUMMARY.md`,
  `PROJECT_COMPLETION_SUMMARY.md`, `PITCH.md`, `START_HERE.md`,
  `QUICK_REFERENCE.md`, `QUICK_START_COPY_PASTE.py`,
  `REAL_TIME_USAGE_GUIDE.py`, `REAL_TIME_USAGE_STEP_BY_STEP.md`,
  `REAL_TIME_VISUAL_GUIDE.md`, `STARTUP_DEPLOYMENT_GUIDE.md`,
  `IMPROVEMENTS_ROADMAP.md`, `CODE_REVIEW_DETAILED.md`,
  `AGENTWALL_GAP_ANALYSIS_TELUGU.md`, `validate_production_readiness.py`).
  Keeps only: `README.md`, `LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`,
  `CHANGELOG.md`.

### Added — previously
- `NetworkEgressGuard` — SSRF protection, domain allowlists, DNS rebinding detection
- `RAGGuard` — Document poisoning protection for RAG pipelines
- `AIWormDetector` — Cross-agent infection chain detection (ComPromptMized defence)
- `ToolSchemaValidator` — JSON Schema validation for tool arguments
- OpenAI Agents SDK integration (`OpenAIAgentsWall`)
- Pydantic AI integration (`PydanticAIWall`)
- LlamaIndex integration (`LlamaIndexWall`)
- Anthropic native SDK integration (`AnthropicWall`)
- Multi-turn slow-drip injection detection in `PromptInjectionInterceptor`
- Unicode homoglyph normalization in prompt injection scanner
- Base64 obfuscation detection in prompt injection scanner
- UK/AU/CA phone formats, UK postcodes, NHS numbers, CA SINs in PII detector
- URL-embedded PII detection and nested JSON/dict PII scanning
- Atomic file writes in `TrustScoreManager` (os.replace, no partial writes)
- Async-safe audit log writes via thread executor
- `asyncio.Lock` in `BackpressureGuard` tool call counter
- `py.typed` marker for mypy compliance
- CI/CD GitHub Actions workflow with Bandit + Semgrep security scans
- Pre-commit hooks configuration (ruff, mypy, bandit, detect-secrets)
- `SECURITY.md` vulnerability disclosure policy
- `CHANGELOG.md` (this file)
- `docs/GDPR_DPA_TEMPLATE.md` — GDPR Data Processing Agreement template
- `docs/HIPAA_BAA_TEMPLATE.md` — HIPAA Business Associate Agreement template
- `docs/SOC2_ROADMAP.md` — SOC 2 Type II compliance roadmap

### Fixed
- `dashboard/server.py`: NameError `wall` → `self._wall` in `_build_app()` scope
- `dashboard/server.py`: WebSocket authentication now enforced in all non-development environments
- `autogen_wall.py`: `asyncio.get_event_loop()` → `asyncio.get_running_loop()` (Python 3.10+)
- `google_adk_wall.py`: `asyncio.get_event_loop()` → safe event loop resolution
- `haystack_wall.py`: `asyncio.get_event_loop()` → `_get_loop()` helper with fallback

### Security
- SEC-001: Unicode normalization + base64 detection + multi-turn tracking in injection detector
- SEC-002: Global phone formats, URL-embedded PII, nested JSON scanning in PII detector
- SEC-005: `MemoryGuard` / RAGGuard wired into interceptor chain
- SEC-006: `NetworkEgressGuard` added (SSRF, metadata endpoint blocking)
- SEC-007: `RAGGuard` added for RAG pipeline protection
- All new modules wired into `wall._setup_interceptors()` at appropriate priorities

---

## [1.1.0] — 2026-04-15

### Added
- Full AI Safety layer: hallucination detection, constitutional guard, behavior drift
- Zero-Trust gateway with agent identity verification
- Trust scoring system with behavioral history
- Human-in-the-loop (HITL) approval workflow with browser UI
- Attestation certificates (cryptographic compliance proofs)
- Multi-agent coordination with priority message queues
- Backpressure guard with circuit breaker
- Excessive agency guard
- Secret scanner interceptor
- MCP Security Guard (Model Context Protocol)
- A2A Security Guard (Agent-to-Agent)
- Context window guard
- Reasoning tracer and explainability module
- Self-learning anomaly detection
- Compliance reporter (GDPR, HIPAA, SOC2, PCI-DSS)
- Prometheus metrics endpoint
- OpenTelemetry OTLP tracing
- Real-time dashboard (FastAPI + WebSocket)
- Integrations: LangChain, LangGraph, CrewAI, OpenAI, AutoGen, Google ADK,
  Amazon Bedrock, Azure AI, Haystack, Semantic Kernel

### Fixed
- HITL `_default_callback` missing `return True` (auto-denied all requests)
- Loop detector comparing hashes instead of content (no false positives)
- Policy rate limiting now global across runs (not per-run)
- EventBus handler `__name__` on `functools.partial` objects

---

## [1.0.0] — 2026-03-01

### Added
- Initial release
- Core interceptor chain with priority ordering
- Prompt injection detection (regex-based)
- PII detection and redaction
- Tool validation (allowlist/blocklist)
- Loop detection
- Timeout guard
- Budget guard
- Taint tracking
- Audit log (JSONL with chain hashing)
- LangChain callback integration
