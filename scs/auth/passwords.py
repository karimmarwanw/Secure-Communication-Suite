"""PBKDF2 password hashing and policy (Karim, PLAN.md section 4.6)."""

from __future__ import annotations


def hash_password(password: str, iterations: int = 600_000) -> str:
    """Returns 'pbkdf2_sha256$<iterations>$<salt_b64>$<hash_b64>' with a new 16-byte salt."""
    raise NotImplementedError


def verify_password(password: str, stored: str) -> bool:
    """Recomputes with the stored salt/iterations; constant-time compare."""
    raise NotImplementedError


def check_password_policy(password: str) -> None:
    """Raises RegistrationError unless: >= 8 chars, has a letter and a digit."""
    raise NotImplementedError
