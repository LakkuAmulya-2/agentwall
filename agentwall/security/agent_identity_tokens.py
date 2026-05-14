"""
Agent Identity Tokens — JWT-based per-agent credentials.

Prevents agent impersonation by requiring signed JWT tokens for each agent run.
Supports RS256 (RSA) and ES256 (ECDSA) algorithms.

Features:
- Per-agent identity with role and permissions
- Expiration-based token lifecycle
- Signature verification for authenticity
- OWASP LLM security compliance

Environment variables:
- AGENTWALL_JWT_SECRET: Secret key for HS256 (symmetric)
- AGENTWALL_JWT_PRIVATE_KEY: RSA/ECDSA private key (asymmetric)
- AGENTWALL_JWT_PUBLIC_KEY: RSA/ECDSA public key (for verification)
- AGENTWALL_JWT_ALGORITHM: HS256 (default) | RS256 | ES256
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

logger = logging.getLogger("agentwall.security.agent_identity")

# Configuration
_JWT_ALGORITHM = os.getenv("AGENTWALL_JWT_ALGORITHM", "HS256")
_JWT_SECRET = os.getenv("AGENTWALL_JWT_SECRET", "change-me-in-production").encode()
_JWT_PRIVATE_KEY = os.getenv("AGENTWALL_JWT_PRIVATE_KEY")
_JWT_PUBLIC_KEY = os.getenv("AGENTWALL_JWT_PUBLIC_KEY")
_JWT_EXPIRATION_SECONDS = int(os.getenv("AGENTWALL_JWT_EXPIRATION_SECONDS", "3600"))


@dataclass
class AgentIdentity:
    """
    JWT-based agent identity.

    Attributes:
        agent_id: Unique agent identifier
        agent_role: RBAC role (admin, standard, restricted, readonly)
        permissions: List of allowed tools/operations
        issued_at: Token issue timestamp
        expires_at: Token expiration timestamp
        token: Signed JWT token
    """

    agent_id: str
    agent_role: str = "standard"
    permissions: list[str] = field(default_factory=list)
    issued_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    expires_at: str = ""
    token: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for JWT encoding."""
        return {
            "agent_id": self.agent_id,
            "agent_role": self.agent_role,
            "permissions": self.permissions,
            "iat": int(datetime.fromisoformat(self.issued_at).timestamp()),
            "exp": int(datetime.fromisoformat(self.expires_at).timestamp()),
        }

    @staticmethod
    def create(
        agent_id: str,
        agent_role: str = "standard",
        permissions: list[str] | None = None,
        expiration_seconds: int = _JWT_EXPIRATION_SECONDS,
    ) -> AgentIdentity:
        """
        Create a new agent identity token.

        Args:
            agent_id: Agent identifier
            agent_role: Role (admin, standard, restricted, readonly)
            permissions: Allowed operations (default: all)
            expiration_seconds: Token lifetime in seconds

        Returns:
            AgentIdentity with signed JWT token
        """
        now = datetime.now(timezone.utc)
        expires = now + timedelta(seconds=expiration_seconds)

        identity = AgentIdentity(
            agent_id=agent_id,
            agent_role=agent_role,
            permissions=permissions or [],
            issued_at=now.isoformat(),
            expires_at=expires.isoformat(),
        )

        # Sign token
        identity.token = _sign_jwt(identity.to_dict())
        return identity

    @staticmethod
    def verify(token: str) -> AgentIdentity | None:
        """
        Verify JWT token and return identity.

        Args:
            token: JWT token to verify

        Returns:
            AgentIdentity if valid, None otherwise
        """
        try:
            payload = _verify_jwt(token)
            if not payload:
                return None

            # Check expiration
            exp = payload.get("exp", 0)
            if exp < time.time():
                logger.warning("Token expired: agent_id=%s", payload.get("agent_id"))
                return None

            identity = AgentIdentity(
                agent_id=payload["agent_id"],
                agent_role=payload.get("agent_role", "standard"),
                permissions=payload.get("permissions", []),
                issued_at=datetime.fromtimestamp(
                    payload["iat"], tz=timezone.utc
                ).isoformat(),
                expires_at=datetime.fromtimestamp(
                    exp, tz=timezone.utc
                ).isoformat(),
                token=token,
            )
            return identity

        except Exception as e:
            logger.error("Token verification failed: %s", e)
            return None


def _sign_jwt(payload: dict[str, Any]) -> str:
    """Sign JWT with configured algorithm."""
    if _JWT_ALGORITHM == "HS256":
        # HMAC-SHA256 (symmetric)
        header = _base64_encode({"alg": "HS256", "typ": "JWT"})
        payload_encoded = _base64_encode(payload)
        message = f"{header}.{payload_encoded}"

        signature = hmac.new(
            _JWT_SECRET, message.encode(), hashlib.sha256
        ).digest()
        signature_encoded = _base64_encode_bytes(signature)

        return f"{message}.{signature_encoded}"

    elif _JWT_ALGORITHM == "RS256" and _JWT_PRIVATE_KEY:
        # RSA-2048 (asymmetric)
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding
            from cryptography.hazmat.backends import default_backend

            private_key = serialization.load_pem_private_key(
                _JWT_PRIVATE_KEY.encode(),
                password=None,
                backend=default_backend(),
            )

            header = _base64_encode({"alg": "RS256", "typ": "JWT"})
            payload_encoded = _base64_encode(payload)
            message = f"{header}.{payload_encoded}"

            signature = private_key.sign(
                message.encode(),
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
            signature_encoded = _base64_encode_bytes(signature)

            return f"{message}.{signature_encoded}"
        except ImportError:
            logger.warning("cryptography not installed, falling back to HS256")
            return _sign_jwt_hs256(payload)

    elif _JWT_ALGORITHM == "ES256" and _JWT_PRIVATE_KEY:
        # ECDSA (asymmetric, faster than RSA)
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.backends import default_backend

            private_key = serialization.load_pem_private_key(
                _JWT_PRIVATE_KEY.encode(),
                password=None,
                backend=default_backend(),
            )

            header = _base64_encode({"alg": "ES256", "typ": "JWT"})
            payload_encoded = _base64_encode(payload)
            message = f"{header}.{payload_encoded}"

            signature = private_key.sign(message.encode(), ec.ECDSA(hashes.SHA256()))
            signature_encoded = _base64_encode_bytes(signature)

            return f"{message}.{signature_encoded}"
        except ImportError:
            logger.warning("cryptography not installed, falling back to HS256")
            return _sign_jwt_hs256(payload)

    # Fallback to HS256
    return _sign_jwt_hs256(payload)


def _sign_jwt_hs256(payload: dict[str, Any]) -> str:
    """Sign JWT with HS256."""
    header = _base64_encode({"alg": "HS256", "typ": "JWT"})
    payload_encoded = _base64_encode(payload)
    message = f"{header}.{payload_encoded}"

    signature = hmac.new(
        _JWT_SECRET, message.encode(), hashlib.sha256
    ).digest()
    signature_encoded = _base64_encode_bytes(signature)

    return f"{message}.{signature_encoded}"


def _verify_jwt(token: str) -> dict[str, Any] | None:
    """Verify JWT signature and return payload."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None

        header_encoded, payload_encoded, signature_encoded = parts
        message = f"{header_encoded}.{payload_encoded}"

        if _JWT_ALGORITHM == "HS256":
            # Verify HMAC
            expected_sig = hmac.new(
                _JWT_SECRET, message.encode(), hashlib.sha256
            ).digest()
            expected_encoded = _base64_encode_bytes(expected_sig)

            if not hmac.compare_digest(signature_encoded, expected_encoded):
                return None

        elif _JWT_ALGORITHM == "RS256" and _JWT_PUBLIC_KEY:
            # Verify RSA
            try:
                from cryptography.hazmat.primitives import hashes, serialization
                from cryptography.hazmat.primitives.asymmetric import padding
                from cryptography.hazmat.backends import default_backend

                public_key = serialization.load_pem_public_key(
                    _JWT_PUBLIC_KEY.encode(),
                    backend=default_backend(),
                )

                signature = _base64_decode(signature_encoded)
                public_key.verify(
                    signature,
                    message.encode(),
                    padding.PKCS1v15(),
                    hashes.SHA256(),
                )
            except Exception:
                return None

        elif _JWT_ALGORITHM == "ES256" and _JWT_PUBLIC_KEY:
            # Verify ECDSA
            try:
                from cryptography.hazmat.primitives import hashes, serialization
                from cryptography.hazmat.primitives.asymmetric import ec
                from cryptography.hazmat.backends import default_backend

                public_key = serialization.load_pem_public_key(
                    _JWT_PUBLIC_KEY.encode(),
                    backend=default_backend(),
                )

                signature = _base64_decode(signature_encoded)
                public_key.verify(
                    signature,
                    message.encode(),
                    ec.ECDSA(hashes.SHA256()),
                )
            except Exception:
                return None

        # Decode payload
        payload = _base64_decode_json(payload_encoded)
        return payload

    except Exception as e:
        logger.error("JWT verification error: %s", e)
        return None


def _base64_encode(data: dict[str, Any]) -> str:
    """Encode dict to base64 URL-safe string."""
    json_str = json.dumps(data, separators=(",", ":"))
    return _base64_encode_bytes(json_str.encode()).rstrip("=")


def _base64_encode_bytes(data: bytes) -> str:
    """Encode bytes to base64 URL-safe string."""
    import base64

    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _base64_decode(data: str) -> bytes:
    """Decode base64 URL-safe string to bytes."""
    import base64

    # Add padding
    padding = 4 - (len(data) % 4)
    if padding != 4:
        data += "=" * padding

    return base64.urlsafe_b64decode(data)


def _base64_decode_json(data: str) -> dict[str, Any]:
    """Decode base64 URL-safe string to JSON."""
    decoded = _base64_decode(data)
    return json.loads(decoded)
