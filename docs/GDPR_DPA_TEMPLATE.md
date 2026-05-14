# GDPR Data Processing Agreement (DPA) Template

> **IMPORTANT**: This is a template for informational purposes.
> Have your legal counsel review and customize before use.
> This does not constitute legal advice.

---

## Data Processing Agreement

Between:

**Controller**: [Your Organization Name] ("Controller")
**Processor**: [Customer Organization Name] ("Processor")

Date: [DATE]

---

## 1. Subject Matter and Purpose

1.1 This Data Processing Agreement ("DPA") applies to the processing of personal data
    using AgentWall and associated AI agent systems.

1.2 The Processor processes personal data on behalf of the Controller to:
    - Monitor AI agent behavior for security threats
    - Detect and redact PII from agent inputs/outputs
    - Maintain audit logs for compliance purposes
    - Generate attestation certificates for regulatory evidence

---

## 2. Nature and Purpose of Processing

**Data Processed**:
- AI agent inputs and outputs (which may contain personal data)
- System event metadata (agent IDs, timestamps, run IDs)
- Security threat logs (sanitized/redacted)
- Attestation certificates

**Processing Activities**:
- Real-time PII detection and redaction (GDPR Art. 4, Art. 5(1)(f))
- Security monitoring and threat detection
- Compliance reporting (audit trail maintenance)
- Cryptographic attestation generation

**Data Subjects**: End users whose data is processed by AI agents

---

## 3. Duration

Processing duration matches the term of the main service agreement plus
retention period specified in Section 8.

---

## 4. Controller's Obligations (GDPR Art. 28(3))

The Controller shall:
- Provide lawful instructions for processing
- Ensure a legal basis for processing personal data
- Respond to data subject requests within statutory timeframes
- Maintain records of processing activities (Art. 30)
- Conduct DPIAs where required (Art. 35)

---

## 5. Processor's Obligations

The Processor (using AgentWall) shall:

**5.1 Confidentiality** (Art. 28(3)(b))
- Process data only on documented instructions
- Ensure personnel are bound by confidentiality obligations
- Not disclose data to third parties without Controller's consent

**5.2 Security** (Art. 32)
AgentWall implements the following technical measures:
- End-to-end PII detection and redaction before logging
- HMAC-signed audit logs (tamper-evident chain hashing)
- Cryptographic attestation certificates per run
- Zero-trust agent identity verification
- Network egress controls (SSRF prevention)
- Prompt injection detection and blocking
- Rate limiting and abuse prevention

**5.3 Sub-processors** (Art. 28(2))
- List of approved sub-processors: [Attach Schedule A]
- Controller provides general written authorization for sub-processors
- Processor notifies Controller of changes to sub-processors

**5.4 Data Subject Rights** (Art. 28(3)(e))
- Processor assists Controller in responding to data subject requests
- Audit logs can be queried by run_id for data subject access requests

**5.5 Security Assistance** (Art. 28(3)(f))
- Provides audit logs and attestation certificates for Article 32 compliance
- Supports DPIA process with documentation of security measures

**5.6 Return/Deletion** (Art. 28(3)(g))
- On termination, return or delete all personal data within 30 days
- Certify deletion in writing upon request

**5.7 Audit Rights** (Art. 28(3)(h))
- Makes available all necessary information to demonstrate compliance
- Allows audits by Controller or authorized auditor

---

## 6. International Transfers (GDPR Art. 44-49)

If processing occurs outside the EEA:
- Transfers rely on [EU Standard Contractual Clauses / Adequacy Decision]
- Data is not transferred to countries without adequate protection
- Controller is notified before any cross-border transfer begins

---

## 7. Incident Notification (Art. 33-34)

**7.1** Processor notifies Controller of personal data breaches within **72 hours** of discovery.

**7.2** Notification includes:
- Nature of the breach
- Categories and approximate number of individuals affected
- Likely consequences
- Measures taken or proposed

---

## 8. Data Retention

| Data Type | Retention Period | Basis |
|-----------|-----------------|-------|
| Audit logs | 7 years | Regulatory compliance |
| Security events | 2 years | Legitimate interest (Art. 6(1)(f)) |
| PII (before redaction) | Not retained | Redacted in real-time |
| Attestation certificates | Duration of main agreement + 7 years | Regulatory |

---

## 9. AgentWall GDPR Configuration Checklist

```python
from agentwall import AgentWall, AgentWallConfig
from agentwall.core.config import SecurityConfig, ObservabilityConfig

config = AgentWallConfig(
    security=SecurityConfig(
        enable_pii_detection=True,    # Required
        pii_redact=True,               # Required — redact PII before logging
    ),
    observability=ObservabilityConfig(
        enable_audit_log=True,         # Required — maintain audit trail
        trace_pii=False,               # Required — don't log PII in traces
    ),
)
wall = AgentWall(config)
```

---

## 10. Signatures

**For the Controller:**

Name: _______________________
Title: _______________________
Date: _______________________
Signature: ___________________

**For the Processor:**

Name: _______________________
Title: _______________________
Date: _______________________
Signature: ___________________
