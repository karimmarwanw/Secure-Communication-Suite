"""JSON user database with lockout (Karim, PLAN.md section 4.6)."""

from __future__ import annotations


class UserStore:
    """JSON file (data/users.json): {username: {"password_hash", "created_at",
    "failed_attempts", "locked_until", "public_key_pem" | None}}.
    Thread-safe (threading.Lock), atomic writes (write temp file then os.replace)."""

    def __init__(self, path: str = "data/users.json") -> None:
        """Load the user file (empty store if missing)."""
        raise NotImplementedError

    def register(self, username: str, password: str, public_key_pem: bytes | None = None) -> None:
        """Add a user. RegistrationError if taken, bad username (3-32 chars, [A-Za-z0-9_])
        or weak password."""
        raise NotImplementedError

    def authenticate(self, username: str, password: str) -> None:
        """AuthenticationError on any failure, same message for unknown user and wrong password.
        Counts failures and locks after MAX_FAILED_LOGINS for LOCKOUT_SECONDS."""
        raise NotImplementedError

    def set_public_key(self, username: str, public_key_pem: bytes) -> None:
        """Store the user's public key PEM."""
        raise NotImplementedError

    def get_public_key(self, username: str) -> bytes | None:
        """Return the user's public key PEM, or None if not set."""
        raise NotImplementedError

    def exists(self, username: str) -> bool:
        """True if the username is registered."""
        raise NotImplementedError
