"""RSA challenge-response login (Karim, PLAN.md section 4.6)."""

from __future__ import annotations

from Crypto.PublicKey.RSA import RsaKey


def make_challenge() -> bytes:
    """Return 32 random bytes."""
    raise NotImplementedError


def sign_challenge(private_key: RsaKey, challenge: bytes, username: str) -> bytes:
    """Signs b"SCS-LOGIN|" + username + b"|" + challenge (binds the user and the purpose)."""
    raise NotImplementedError


def verify_challenge(public_key: RsaKey, challenge: bytes, username: str, signature: bytes) -> bool:
    """True if signature is a valid sign_challenge output for this user and challenge."""
    raise NotImplementedError
