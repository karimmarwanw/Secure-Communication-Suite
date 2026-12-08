"""PBKDF2 password hashing and policy (Karim, PLAN.md section 4.6).

Stored format: ``pbkdf2_sha256$<iterations>$<salt_b64>$<hash_b64>``.
Each password gets a new random salt, so equal passwords hash differently, and
the high iteration count makes every guess slow for an attacker.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets

from scs.config import PBKDF2_ITERATIONS, PBKDF2_SALT_BYTES
from scs.errors import RegistrationError

ALGORITHM = "pbkdf2_sha256"
HASH_NAME = "sha256"
DERIVED_KEY_BYTES = 32  # SHA-256 output size
MIN_PASSWORD_LENGTH = 8


def _derive(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac(
        HASH_NAME, password.encode("utf-8"), salt, iterations, DERIVED_KEY_BYTES
    )


def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    """Returns 'pbkdf2_sha256$<iterations>$<salt_b64>$<hash_b64>' with a new 16-byte salt."""
    if not isinstance(password, str):
        raise TypeError("password must be a str")
    if iterations < 1:
        raise ValueError("iterations must be a positive integer")
    salt = secrets.token_bytes(PBKDF2_SALT_BYTES)
    digest = _derive(password, salt, iterations)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    hash_b64 = base64.b64encode(digest).decode("ascii")
    return f"{ALGORITHM}${iterations}${salt_b64}${hash_b64}"


def verify_password(password: str, stored: str) -> bool:
    """Recomputes with the stored salt/iterations; constant-time compare.

    Returns False (never raises) for a wrong password or a malformed stored string.
    """
    if not isinstance(password, str) or not isinstance(stored, str):
        return False
    parts = stored.split("$")
    if len(parts) != 4 or parts[0] != ALGORITHM:
        return False
    _, iter_text, salt_b64, hash_b64 = parts
    if not iter_text.isdigit():
        return False
    iterations = int(iter_text)
    if iterations < 1:
        return False
    try:
        salt = base64.b64decode(salt_b64, validate=True)
        expected = base64.b64decode(hash_b64, validate=True)
    except (binascii.Error, ValueError):
        return False
    if not salt or not expected:
        return False
    actual = hashlib.pbkdf2_hmac(
        HASH_NAME, password.encode("utf-8"), salt, iterations, len(expected)
    )
    return hmac.compare_digest(actual, expected)


def check_password_policy(password: str) -> None:
    """Raises RegistrationError unless: >= 8 chars, has a letter and a digit."""
    if not isinstance(password, str):
        raise RegistrationError("Password must be text")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise RegistrationError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long")
    if not any(ch.isalpha() for ch in password):
        raise RegistrationError("Password must contain at least one letter")
    if not any(ch.isdigit() for ch in password):
        raise RegistrationError("Password must contain at least one digit")
