# HIPAA Business Associate Agreement (BAA) Template

> **IMPORTANT**: This is a template for informational purposes.
> Have healthcare compliance counsel review before use.
> This does not constitute legal advice.

---

## Business Associate Agreement

Effective Date: [DATE]

**Covered Entity**: [Healthcare Organization Name] ("Covered Entity")
**Business Associate**: [Organization using AgentWall] ("Business Associate")

---

## Recitals

The Covered Entity uses AI agents that may process Protected Health Information (PHI).
The Business Associate provides the AgentWall AI security platform, which processes
PHI on behalf of the Covered Entity.

This BAA is required by the Health Insurance Portability and Accountability Act of 1996
(HIPAA), as amended by the HITECH Act (45 CFR Parts 160 and 164).

---

## 1. Definitions (45 CFR § 164.304)

- **PHI**: Protected Health Information in any form (electronic, paper, oral)
- **ePHI**: Electronic Protected Health Information
- **Breach**: Acquisition, access, use, or disclosure of unsecured PHI in violation of HIPAA
- **Security Incident**: Attempted or successful unauthorized access, use, disclosure,
  modification, or destruction of information or interference with operations

---

## 2. Business Associate Obligations

### 2.1 Use and Disclosure Limitations (45 CFR § 164.504(e)(2)(ii))

Business Associate shall:
- Use or disclose PHI only as permitted by this BAA or required by law
- Use appropriate safeguards to prevent unauthorized use/disclosure
- Report any use/disclosure not permitted by this BAA within **30 days**

### 2.2 Technical Safeguards (45 CFR § 164.312)

AgentWall provides the following HIPAA-aligned safeguards:

**Access Controls (§ 164.312(a))**
- Zero-trust agent identity verification (each agent authenticated per run)
- Role-based access via `agent_role` system
- Dashboard authentication required (token-based)

**Audit Controls (§ 164.312(b))**
- Cryptographic audit log with tamper-evident chain hashing
- All PHI access events logged with agent_id, run_id, timestamp
- Attestation certificates providing run-level compliance proof
- Query API: `GET /api/audit/query?agent_id=X` for audit trail access

**Integrity Controls (§ 164.312(c))**
- SHA-256 chain hashing on all audit records
- HMAC-signed attestation certificates
- Audit log verification: `agentwall.observability.audit_log.verify_audit_log()`

**Transmission Security (§ 164.312(e))**
- Dashboard runs on localhost by default; TLS required for remote access
- Network egress guard blocks unencrypted HTTP outbound connections
- SSRF protection prevents agents from reaching internal systems

**PHI Minimum Necessary (§ 164.514(d))**
- PII/PHI detector scans all agent inputs and outputs
- PHI is redacted before being written to audit logs (when `pii_redact=True`)
- Medical Record Numbers (MRN) detection built-in

### 2.3 HITECH Breach Notification (45 CFR § 164.400–414)

In the event of a breach involving PHI:
- Notify Covered Entity within **60 days** of discovery (HITECH § 13402)
- Notification includes: nature, PHI involved, who accessed, what was done,
  what has been done to mitigate, contact information
- Cooperate with Covered Entity's breach investigation

### 2.4 Subcontractors (45 CFR § 164.504(e)(2)(ii)(D))

- Obtain written agreement from all subcontractors who handle PHI
- Ensure subcontractors comply with HIPAA Security Rule
- Subcontractor list: [Attach Schedule A]

---

## 3. Permitted Uses and Disclosures

Business Associate may use or disclose PHI for:
1. Performance of services under the main service agreement
2. Proper management and administration of Business Associate
3. Data aggregation services (de-identified, per 45 CFR § 164.514)
4. As required by law (with notice to Covered Entity where feasible)

---

## 4. Covered Entity Obligations

Covered Entity shall:
- Provide notice of Privacy Practices as required by 45 CFR § 164.520
- Obtain consents/authorizations required for disclosures to Business Associate
- Notify Business Associate of restrictions on PHI that affect Business Associate
- Not request Business Associate to use/disclose PHI in violation of HIPAA

---

## 5. Term and Termination

- **Term**: Commences on Effective Date; continues until terminated
- **Termination for Breach**: Either party may terminate immediately upon material breach
- **Effect of Termination**: Business Associate returns or destroys all PHI within **30 days**
- If return/destruction is infeasible, protections extend beyond termination

---

## 6. AgentWall HIPAA Configuration

```python
from agentwall import AgentWall, AgentWallConfig
from agentwall.core.config import (
    SecurityConfig, ObservabilityConfig, GovernanceConfig
)

hipaa_config = AgentWallConfig(
    security=SecurityConfig(
        enable_pii_detection=True,         # Required: detect PHI
        pii_redact=True,                    # Required: redact before logging
    ),
    observability=ObservabilityConfig(
        enable_audit_log=True,              # Required: audit trail
        trace_pii=False,                    # Required: no PHI in traces
        audit_log_path="./hipaa_audit.jsonl",
    ),
    governance=GovernanceConfig(
        enable_compliance_checks=True,
        compliance_standards=["hipaa"],
    ),
)

wall = AgentWall(hipaa_config)
```

**HIPAA Safe Harbor fields detected by AgentWall PII detector:**
- Names (via API key / password patterns + context)
- Geographic data (IP addresses)
- Dates (DOB, dates of service via DOB pattern)
- Phone numbers (US/UK/AU/CA)
- Email addresses
- SSNs
- Medical Record Numbers (MRN)
- Health plan numbers (via API_KEY pattern)
- IBAN (account numbers)

---

## 7. Miscellaneous

- **Governing Law**: [State] law; federal HIPAA requirements supersede where applicable
- **Entire Agreement**: This BAA, together with the main service agreement, constitutes
  the entire agreement regarding PHI
- **Amendment**: This BAA may be amended by written agreement as required by law changes

---

## 8. Signatures

**Covered Entity:**

Organization: _______________________
Name: _______________________
Title: _______________________
Date: _______________________
Signature: ___________________

**Business Associate:**

Organization: _______________________
Name: _______________________
Title: _______________________
Date: _______________________
Signature: ___________________
