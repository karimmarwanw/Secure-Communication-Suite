"""Simple JSON certificates signed by the server CA key (Youssef, PLAN.md section 4.5)."""

from __future__ import annotations

from Crypto.PublicKey.RSA import RsaKey


def issue_certificate(
    ca_private_key: RsaKey,
    username: str,
    user_public_key: RsaKey,
    validity_days: int = 365,
) -> dict:
    """Returns {"subject","public_key_pem","issued_at","expires_at","issuer_fp","signature"}.
    signature = PSS over the canonical JSON of every other field (sorted keys)."""
    raise NotImplementedError


def verify_certificate(ca_public_key: RsaKey, cert: dict, now: float | None = None) -> RsaKey:
    """Checks signature and expiry; returns the subject's public key.
    Raises IntegrityError (bad signature) or AuthenticationError (expired)."""
    raise NotImplementedError
