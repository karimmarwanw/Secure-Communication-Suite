"""Simple JSON certificates signed by the server CA key (Youssef, PLAN.md section 4.5).

A certificate is a small ID card: "this public key belongs to this user until this date",
signed by the server (the CA). It is a plain dict so it can travel as JSON.
"""

from __future__ import annotations

import base64
import binascii
import json
import time

from Crypto.PublicKey.RSA import RsaKey

from scs.crypto.asymmetric import (
    fingerprint,
    public_key_from_pem,
    public_key_to_pem,
    sign,
    verify_signature,
)
from scs.errors import AuthenticationError, IntegrityError, KeyStoreError

SECONDS_PER_DAY = 24 * 60 * 60

# Every field except "signature", with the type it must have.
_SIGNED_FIELDS = {
    "subject": str,
    "public_key_pem": str,
    "issued_at": int,
    "expires_at": int,
    "issuer_fp": str,
}
_ALL_FIELDS = set(_SIGNED_FIELDS) | {"signature"}


def _signed_bytes(cert: dict) -> bytes:
    """Canonical JSON (sorted keys, no spaces) of every field except the signature,
    so the same card always gives the same bytes, whatever order the dict is in."""
    body = {name: cert[name] for name in _SIGNED_FIELDS}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def issue_certificate(
    ca_private_key: RsaKey,
    username: str,
    user_public_key: RsaKey,
    validity_days: int = 365,
) -> dict:
    """Returns {"subject","public_key_pem","issued_at","expires_at","issuer_fp","signature"}.
    signature = PSS over the canonical JSON of every other field (sorted keys)."""
    if not ca_private_key.has_private():
        raise ValueError("the CA key must be a private key")
    if not isinstance(username, str) or not username:
        raise ValueError("username must be a non-empty string")
    if isinstance(validity_days, bool) or not isinstance(validity_days, int) or validity_days < 1:
        raise ValueError("validity_days must be a whole number of at least 1")

    issued_at = int(time.time())
    cert = {
        "subject": username,
        "public_key_pem": public_key_to_pem(user_public_key).decode("ascii"),
        "issued_at": issued_at,
        "expires_at": issued_at + validity_days * SECONDS_PER_DAY,
        "issuer_fp": fingerprint(ca_private_key),
    }
    signature = sign(ca_private_key, _signed_bytes(cert))
    cert["signature"] = base64.b64encode(signature).decode("ascii")
    return cert


def verify_certificate(ca_public_key: RsaKey, cert: dict, now: float | None = None) -> RsaKey:
    """Checks signature and expiry; returns the subject's public key.
    Raises IntegrityError (bad signature) or AuthenticationError (expired)."""
    _check_shape(cert)

    if cert["issuer_fp"] != fingerprint(ca_public_key):
        raise IntegrityError("certificate was not issued by this CA")
    try:
        signature = base64.b64decode(cert["signature"], validate=True)
    except (binascii.Error, ValueError):
        raise IntegrityError("certificate signature is not valid base64") from None
    # The signature is checked before anything else is trusted, dates included.
    if not verify_signature(ca_public_key, _signed_bytes(cert), signature):
        raise IntegrityError("certificate signature is not valid")

    if now is None:
        now = time.time()
    if now >= cert["expires_at"]:
        raise AuthenticationError(f"certificate for {cert['subject']!r} has expired")

    try:
        return public_key_from_pem(cert["public_key_pem"].encode("ascii"))
    except (KeyStoreError, UnicodeEncodeError):
        raise IntegrityError("certificate holds an invalid public key") from None


def _check_shape(cert: object) -> None:
    """Exactly the six fields, each of the right type, or IntegrityError."""
    if not isinstance(cert, dict) or set(cert) != _ALL_FIELDS:
        raise IntegrityError("malformed certificate: wrong fields")
    if not isinstance(cert["signature"], str):
        raise IntegrityError("malformed certificate: signature must be text")
    for name, kind in _SIGNED_FIELDS.items():
        value = cert[name]
        # bool is a kind of int in Python, so True must be refused by hand.
        if isinstance(value, bool) or not isinstance(value, kind):
            raise IntegrityError(f"malformed certificate: {name} must be {kind.__name__}")
