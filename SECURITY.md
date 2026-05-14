# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 1.2.x   | ✅ Active support |
| 1.1.x   | ⚠️ Security fixes only |
| 1.0.x   | ⚠️ Security fixes only |
| < 1.0   | ❌ No support |

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities via GitHub Issues.**

### Private Disclosure

Report security vulnerabilities by emailing: **security@agentwall.dev**

Include:
1. **Description** — What is the vulnerability?
2. **Impact** — What can an attacker accomplish?
3. **Reproduction steps** — Minimal proof-of-concept
4. **Affected versions** — Which AgentWall versions are vulnerable?
5. **Suggested fix** (optional but appreciated)

### Response Timeline

| Stage | Target |
|-------|--------|
| Acknowledgement | 48 hours |
| Initial assessment | 5 business days |
| Fix release | 30 days (critical: 7 days) |
| Public disclosure | 90 days from report (coordinated) |

### Severity Definitions

| Severity | Examples | Response |
|----------|----------|----------|
| **Critical** | RCE, auth bypass, data exfiltration | Patch within 7 days |
| **High** | Privilege escalation, injection bypass | Patch within 30 days |
| **Medium** | Information disclosure, DoS | Patch within 60 days |
| **Low** | Rate limit bypass, log injection | Patch within 90 days |

## Security Design Principles

AgentWall is a **security product**. We hold ourselves to a higher standard:

- **Defence in depth** — Multiple independent layers; no single point of failure
- **Fail secure** — On error, block rather than allow
- **Least privilege** — Agents get minimum required permissions
- **Zero trust** — Every agent run is authenticated and authorized
- **Cryptographic integrity** — Attestation certificates are HMAC-signed
- **Audit trail** — All security events are logged with tamper-evident chain hashing

## Known Limitations

- Attestation certificates use HMAC-SHA256 (symmetric) — not asymmetric PKI.
  Set `AGENTWALL_ATTESTATION_KEY` to a strong random key in production.
- Rate limiting is in-memory by default; use Redis backend for distributed deployments.
- Prompt injection detection is heuristic-based; it does not provide 100% coverage.
  Use `semantic_injection_detector` module for NLI-based detection.

## Vulnerability Disclosure Policy (VDP)

We follow coordinated disclosure. We will:
- Acknowledge your report promptly
- Keep you informed of our progress
- Credit you in our CHANGELOG (unless you prefer anonymity)
- Not pursue legal action against researchers acting in good faith

## Bug Bounty

We do not currently operate a formal bug bounty program. Researchers who
responsibly disclose critical/high vulnerabilities will be credited publicly
and may receive OSS swag.

## PGP Key

```
-----BEGIN PGP PUBLIC KEY BLOCK-----
(Key to be published at https://agentwall.dev/.well-known/security.txt)
-----END PGP PUBLIC KEY BLOCK-----
```

## Security.txt

See: https://agentwall.dev/.well-known/security.txt
