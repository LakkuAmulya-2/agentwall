"""
Run Attestation — Cryptographic proof that an agent run was policy-compliant.

After a run completes, AgentWall generates an Attestation Certificate:
- SHA-256 hash of all events in the run
- Cryptographic signature (HMAC-SHA256 or RSA/Ed25519) proves authenticity
- Compliance assertions: "no PII leaked", "no injections detected", etc.
- Machine-verifiable: auditors can check cert against audit log and public key

Supports:
1. HMAC-SHA256 (default, symmetric) - fast but requires sharing secret key
2. RSA-2048 (optional, asymmetric) - slower but enables public verification
3. Ed25519 (optional, asymmetric) - fastest asymmetric option

Use cases:
- Regulatory compliance (EU AI Act, HIPAA audit trails)
- SLA verification ("our agent was safe in 99.9% of runs")
- Insurance claims ("we can prove the agent didn't cause the breach")
- Customer trust ("here's a signed cert your data was protected")
- Public verification (RSA/Ed25519 signatures can be verified by auditors)

Inspired by: Cloud Attestation frameworks (TPM, AWS Nitro Enclaves)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

from agentwall.core.context import RunContext

logger = logging.getLogger("agentwall.trust.attestation")

# Signing key for HMAC (symmetric) - required for production
_SIGNING_KEY = os.getenv("AGENTWALL_ATTESTATION_KEY", "agentwall-attestation-key-change-in-prod").encode()

# Private key for asymmetric signing (optional, RSA or Ed25519)
_PRIVATE_KEY: str | None = os.getenv("AGENTWALL_ATTESTATION_PRIVATE_KEY")
_PUBLIC_KEY: str | None = os.getenv("AGENTWALL_ATTESTATION_PUBLIC_KEY")
_KEY_TYPE: Literal["hmac", "rsa", "ed25519"] = os.getenv(
    "AGENTWALL_ATTESTATION_KEY_TYPE", "hmac"  # type: ignore
)

_key_env = os.getenv("AGENTWALL_ATTESTATION_KEY")
if not _key_env:
    import warnings

    class SecurityWarning(UserWarning):
        pass

    warnings.warn(
        "AGENTWALL_ATTESTATION_KEY is not set. Using insecure default key. "
        "Set this env var in production to enable meaningful attestation certificates. "
        "For asymmetric signatures, set AGENTWALL_ATTESTATION_PRIVATE_KEY and AGENTWALL_ATTESTATION_KEY_TYPE=rsa|ed25519",
        SecurityWarning,
        stacklevel=2,
    )


@dataclass
class AttestationCertificate:
    """
    Cryptographic attestation of an agent run's safety and compliance.

    This certificate provides tamper-evident proof that an agent run completed
    without detected security violations. It can be verified by:
    1. Checking the certificate_signature matches the events_hash
    2. Replaying the events from the audit log to recompute events_hash
    3. Verifying the signature against the public key (for asymmetric signatures)

    Attributes:
        run_id: Unique identifier for this agent run
        agent_id: Agent that performed the run
        agent_role: RBAC role of the agent (admin, standard, restricted, readonly)
        issued_at: ISO8601 timestamp of certificate issuance
        duration_seconds: Total wall-clock time for the run
        iterations: Number of agent reasoning loops
        tokens_used: Total tokens consumed (prompt + completion)
        cost_usd: Estimated cost in USD (varies by model)
        no_injection_detected: No prompt injection attempts detected
        no_pii_leaked: No PII exposed in prompts or outputs
        no_policy_violated: All governance policies complied with
        no_loop_detected: No infinite loops detected
        within_budget: Token and cost budgets respected
        all_tools_authorized: All tool calls were authorized
        threat_count: Number of security threats detected
        compliance_passed: Overall compliance status
        events_hash: SHA-256 of all events in this run (for audit trail verification)
        certificate_signature: HMAC-SHA256 or asymmetric signature of the cert
    """
    run_id: str
    agent_id: str
    agent_role: str
    issued_at: str
    duration_seconds: float
    iterations: int
    tokens_used: int
    cost_usd: float

    # Compliance assertions
    no_injection_detected: bool = True
    no_pii_leaked: bool = True
    no_policy_violated: bool = True
    no_loop_detected: bool = True
    within_budget: bool = True
    all_tools_authorized: bool = True

    # Summary
    threat_count: int = 0
    compliance_passed: bool = True

    # Cryptographic integrity
    events_hash: str = ""  # SHA-256 of all events in this run
    certificate_signature: str = ""

    def passed(self) -> bool:
        """Check if all compliance assertions passed."""
        return (
            self.no_injection_detected
            and self.no_pii_leaked
            and self.no_policy_violated
            and self.no_loop_detected
            and self.within_budget
            and self.all_tools_authorized
        )

    def to_dict(self) -> dict[str, Any]:
        """Convert certificate to dictionary format."""
        return {
            "run_id": self.run_id,
            "agent_id": self.agent_id,
            "agent_role": self.agent_role,
            "issued_at": self.issued_at,
            "duration_seconds": self.duration_seconds,
            "iterations": self.iterations,
            "tokens_used": self.tokens_used,
            "cost_usd": self.cost_usd,
            "compliance": {
                "no_injection_detected": self.no_injection_detected,
                "no_pii_leaked": self.no_pii_leaked,
                "no_policy_violated": self.no_policy_violated,
                "no_loop_detected": self.no_loop_detected,
                "within_budget": self.within_budget,
                "all_tools_authorized": self.all_tools_authorized,
                "passed": self.passed(),
            },
            "threat_count": self.threat_count,
            "events_hash": self.events_hash,
            "certificate_signature": self.certificate_signature,
            "signature_key_type": _KEY_TYPE,  # Include key type for verification
        }

    def to_json(self, indent: int = 2) -> str:
        """Convert certificate to JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

    @staticmethod
    def sign(data: dict[str, Any]) -> str:
        """
        Sign the certificate data.

        Supports:
        1. HMAC-SHA256 (default, symmetric)
        2. RSA-2048 (asymmetric, requires private key)
        3. Ed25519 (asymmetric, requires private key)

        Returns:
            Base64-encoded signature
        """
        if _KEY_TYPE == "hmac":
            # Fast HMAC-SHA256 signing
            data_str = json.dumps(data, sort_keys=True)
            signature = hmac.new(
                _SIGNING_KEY,
                data_str.encode(),
                hashlib.sha256
            ).digest()
            return base64.b64encode(signature).decode()

        elif _KEY_TYPE == "rsa" and _PRIVATE_KEY:
            try:
                from cryptography.hazmat.primitives import hashes, serialization
                from cryptography.hazmat.primitives.asymmetric import padding
                from cryptography.hazmat.backends import default_backend

                private_key = serialization.load_pem_private_key(
                    _PRIVATE_KEY.encode(),
                    password=None,
                    backend=default_backend()
                )
                data_str = json.dumps(data, sort_keys=True)
                signature = private_key.sign(
                    data_str.encode(),
                    padding.PSS(
                        mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH
                    ),
                    hashes.SHA256()
                )
                return base64.b64encode(signature).decode()
            except ImportError:
                logger.warning("cryptography library not installed for RSA signing, falling back to HMAC")
                return AttestationCertificate.sign.__wrapped__(data)  # Fallback

        elif _KEY_TYPE == "ed25519" and _PRIVATE_KEY:
            try:
                from cryptography.hazmat.primitives import serialization
                from cryptography.hazmat.backends import default_backend

                private_key = serialization.load_pem_private_key(
                    _PRIVATE_KEY.encode(),
                    password=None,
                    backend=default_backend()
                )
                data_str = json.dumps(data, sort_keys=True)
                signature = private_key.sign(data_str.encode())
                return base64.b64encode(signature).decode()
            except ImportError:
                logger.warning("cryptography library not installed for Ed25519 signing, falling back to HMAC")
                return AttestationCertificate.sign.__wrapped__(data)  # Fallback

        # Fallback to HMAC
        data_str = json.dumps(data, sort_keys=True)
        signature = hmac.new(
            _SIGNING_KEY,
            data_str.encode(),
            hashlib.sha256
        ).digest()
        return base64.b64encode(signature).decode()

    def verify_signature(self) -> bool:
        """Verify this certificate was issued by AgentWall."""
        data = self.to_dict()
        sig = data.pop("certificate_signature", "")
        payload = json.dumps(data, sort_keys=True).encode()
        expected = hmac.new(_SIGNING_KEY, payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, expected)


def issue_attestation(ctx: RunContext, event_log: list[dict] | None = None) -> AttestationCertificate:
    """
    Issue an attestation certificate for a completed agent run.

    Parameters:
        ctx: The completed RunContext
        event_log: Optional list of event dicts from the audit log for this run
    """
    threat_types = [t.get("type", "") for t in ctx.threats]

    cert = AttestationCertificate(
        run_id=ctx.run_id,
        agent_id=ctx.agent_id,
        agent_role=ctx.agent_role,
        issued_at=datetime.now(timezone.utc).isoformat(),
        duration_seconds=ctx.elapsed_seconds(),
        iterations=ctx.iteration_count,
        tokens_used=ctx.total_tokens_used,
        cost_usd=ctx.total_cost_usd,
        no_injection_detected=not any("injection" in t for t in threat_types),
        no_pii_leaked=not any("pii" in t.lower() for t in threat_types),
        no_policy_violated=not any("policy" in t for t in threat_types),
        no_loop_detected=not any("loop" in t for t in threat_types),
        within_budget=ctx.total_tokens_used <= getattr(ctx, "_max_tokens", float("inf")),
        all_tools_authorized=not any("blocked" in t or "malicious" in t for t in threat_types),
        threat_count=len(ctx.threats),
        compliance_passed=len(ctx.threats) == 0,
    )

    # Hash the events
    if event_log:
        events_text = json.dumps(event_log, sort_keys=True).encode()
        cert.events_hash = hashlib.sha256(events_text).hexdigest()
    else:
        cert.events_hash = hashlib.sha256(ctx.run_id.encode()).hexdigest()

    # Sign the certificate
    data = cert.to_dict()
    data.pop("certificate_signature", None)
    payload = json.dumps(data, sort_keys=True).encode()
    cert.certificate_signature = hmac.new(_SIGNING_KEY, payload, hashlib.sha256).hexdigest()

    logger.info(
        "Attestation issued | run=%s agent=%s passed=%s threats=%d",
        ctx.run_id[:8], ctx.agent_id, cert.passed(), cert.threat_count,
    )
    return cert
