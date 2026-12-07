"""In-memory session tokens (Karim, PLAN.md section 4.6)."""

from __future__ import annotations


class SessionManager:
    """In-memory tokens: secrets.token_urlsafe(32), expire after SESSION_TOKEN_TTL_SECONDS."""

    def __init__(self) -> None:
        """Create an empty token table."""
        raise NotImplementedError

    def issue(self, username: str) -> str:
        """Create and return a new token for username."""
        raise NotImplementedError

    def validate(self, token: str) -> str:
        """Return the username; AuthenticationError if invalid or expired."""
        raise NotImplementedError

    def revoke(self, token: str) -> None:
        """Invalidate a token."""
        raise NotImplementedError
