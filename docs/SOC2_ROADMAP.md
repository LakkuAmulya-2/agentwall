# SOC 2 Type II Compliance Roadmap for AgentWall

> This document maps AgentWall's technical controls to SOC 2 Trust Services
> Criteria (TSC) and provides guidance for achieving SOC 2 Type II certification
> when using AgentWall in production.

---

## SOC 2 Trust Services Criteria Coverage

### CC6 — Logical and Physical Access Controls

| Criterion | AgentWall Control | Status |
|-----------|------------------|--------|
| CC6.1 — Logical access security | Zero-Trust Gateway (every run authenticated) | ✅ Built-in |
| CC6.2 — Authentication | `agent_id` + `agent_role` per run | ✅ Built-in |
| CC6.3 — Authorization | Tool allowlist/blocklist + RBAC roles | ✅ Built-in |
| CC6.6 — Transmission security | Network Egress Guard (HTTPS enforcement) | ✅ Built-in |
| CC6.7 — Removable media / data transmission | Taint Guard (tracks sensitive data) | ✅ Built-in |

**Configuration:**
```python
from agentwall.core.config import TrustConfig, SecurityConfig

TrustConfig(
    enable_zero_trust=True,
    require_agent_id=True,
    require_valid_role=True,
    minimum_trust_level="verified",
)
SecurityConfig(
    enable_tool_validation=True,
    allowed_tools=["approved_tool_1", "approved_tool_2"],
)
```

---

### CC7 — System Operations

| Criterion | AgentWall Control | Status |
|-----------|------------------|--------|
| CC7.1 — Detection of unauthorized changes | Tamper-evident audit log (chain hashing) | ✅ Built-in |
| CC7.2 — Monitor for anomalies | Behavioral Anomaly Detection | ✅ Built-in |
| CC7.3 — Evaluate security events | Threat detection + EventBus alerting | ✅ Built-in |
| CC7.4 — Incident response | Structured event log + HITL kill-switch | ✅ Built-in |
| CC7.5 — Identify and disclose vulnerabilities | See SECURITY.md | ✅ Documented |

**Audit Log Configuration:**
```python
from agentwall.core.config import ObservabilityConfig

ObservabilityConfig(
    enable_audit_log=True,
    audit_log_path="/secure/logs/agentwall_audit.jsonl",
    enable_tracing=True,
    trace_pii=False,  # Required for SOC 2
)
```

**Verifying audit log integrity:**
```python
from agentwall.observability.audit_log import verify_audit_log

is_valid, errors = verify_audit_log("/secure/logs/agentwall_audit.jsonl")
assert is_valid, f"Audit log tampered: {errors}"
```

---

### CC8 — Change Management

| Criterion | AgentWall Control | Status |
|-----------|------------------|--------|
| CC8.1 — Authorize, design, test changes | GitHub Actions CI with Bandit + Semgrep | ✅ Built-in |
| Policy change management | Policy Editor requires `allow_policy_edit=True` | ✅ Built-in |

---

### CC9 — Risk Mitigation

| Criterion | AgentWall Control | Status |
|-----------|------------------|--------|
| CC9.1 — Risk identification | Threat detection (injection, PII, loops) | ✅ Built-in |
| CC9.2 — Third-party risk | MCP Guard, A2A Guard | ✅ Built-in |

---

### A1 — Availability

| Criterion | AgentWall Control | Status |
|-----------|------------------|--------|
| A1.1 — Performance monitoring | Prometheus metrics (`/metrics`) | ✅ Built-in |
| A1.2 — Environmental threats | Backpressure Guard, Circuit Breaker | ✅ Built-in |
| A1.3 — Recovery | Budget Guard auto-stops runaway agents | ✅ Built-in |

---

### C1/C2 — Confidentiality

| Criterion | AgentWall Control | Status |
|-----------|------------------|--------|
| C1.1 — Identify confidential info | PII Detector (22+ patterns) | ✅ Built-in |
| C1.2 — Protect confidential info | PII Redaction, Taint Tracking | ✅ Built-in |
| C2.1 — Dispose of confidential info | Audit log retention + GDPR right to erasure | ⚠️ Manual process |

---

### P-Series — Privacy (AICPA Privacy TSC)

| Criterion | AgentWall Control | Status |
|-----------|------------------|--------|
| P3.1 — Collect personal info | PII detection on all inputs | ✅ Built-in |
| P4.1 — Use personal info | PII redaction before LLM/logging | ✅ Built-in |
| P6.1 — Disclosure to third parties | Network Egress Guard | ✅ Built-in |
| P7.1 — Quality of personal info | GDPR DPA template included | ✅ Template |
| P8.1 — Subject access requests | Audit query API (`/api/audit/query`) | ✅ Built-in |

---

## Pre-Audit Checklist

### Environment
- [ ] `AGENTWALL_ATTESTATION_KEY` set to strong random key (not default)
- [ ] `AGENTWALL_DASHBOARD_TOKEN` set in all non-development environments
- [ ] Dashboard runs over TLS in production
- [ ] Audit log written to persistent, backed-up storage
- [ ] Log retention policy configured (minimum 1 year for SOC 2)

### Configuration
- [ ] `pii_redact=True` in SecurityConfig
- [ ] `trace_pii=False` in ObservabilityConfig
- [ ] `allow_policy_edit=False` in DashboardConfig (unless change management process in place)
- [ ] `enable_audit_log=True` in ObservabilityConfig
- [ ] `enable_zero_trust=True` in TrustConfig

### Evidence Collection for Auditors
```python
# Generate compliance report for auditor
from agentwall.governance.compliance_reporter import ComplianceReportGenerator
from agentwall.observability.audit_query import AuditLogQueryEngine, AuditQuery

engine = AuditLogQueryEngine("./agentwall_audit.jsonl")
records, _ = engine.query(AuditQuery(limit=999999))

generator = ComplianceReportGenerator(organization="Your Company")
report = generator.generate_report(records, ["soc2"])
print(report.to_dict())
```

### Attestation Certificates as Evidence
```python
# Issue attestation after each sensitive run
from agentwall.trust.attestation import issue_attestation

cert = issue_attestation(ctx, event_log=audit_records)
print(cert.to_json())  # Provide to auditors as run-level evidence
assert cert.verify_signature()  # Verify authenticity
```

---

## Gap Analysis: What AgentWall Does NOT Cover

| Gap | Recommendation |
|-----|---------------|
| User identity management (human users) | Use your existing IdP (Okta, Auth0, Entra) |
| Physical security | Cloud provider + data center controls |
| Vendor risk assessments | Use SOC 2 reports from LLM providers |
| Business continuity planning | Implement separately; AgentWall adds agent-level HA |
| Background checks | HR process |
| Penetration testing | Commission annual pentest of AgentWall deployment |

---

## Recommended Audit Evidence Package

1. **AgentWall configuration** (sanitized `AgentWallConfig` export)
2. **Audit log integrity verification** output (`verify_audit_log()`)
3. **Compliance report** (`ComplianceReportGenerator` output)
4. **Attestation certificates** for representative runs
5. **CI/CD pipeline** showing security scans (Bandit, Semgrep results)
6. **Incident log** (filtered audit log for `event_type: security.*`)
7. **Policy file** (YAML policy-as-code with change history)
