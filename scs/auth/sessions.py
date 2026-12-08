"""In-memory session tokens (Karim, PLAN.md section 4.6).

After a successful login the server calls ``issue`` and sends the token to the
client in ``AUTH_OK``. Every later request carries the token, and the server
calls ``validate`` to learn who sent it. ``LOGOUT`` calls ``revoke``.

Security choices:

* Tokens come from ``secrets.token_urlsafe(32)``: 32 random bytes from the OS
  CSPRNG, encoded as 43 URL-safe characters (256 bits of entropy).
* The table stores only the SHA-256 digest of each token, never the token
  itself, so a memory dump or debug print of the table does not hand out
  working tokens.
* Expiry is absolute: a token dies ``SESSION_TOKEN_TTL_SECONDS`` after it was
  issued, however often it is used. Using a token never extends it.
* Every failure (unknown, malformed, expired or revoked token) raises
  ``AuthenticationError`` with the same message, so a caller cannot tell which
  case it hit.
* A ``threading.Lock`` guards the table, because the server runs one thread
  per client.
"""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
from dataclasses import dataclass

from scs.config import SESSION_TOKEN_TTL_SECONDS
from scs.errors import AuthenticationError

TOKEN_BYTES = 32  # token_urlsafe(32) gives 43 characters
INVALID_TOKEN = "Invalid or expired session token"


@dataclass(frozen=True)
class _Session:
    username: str
    expires_at: float


class SessionManager:
    """In-memory tokens: secrets.token_urlsafe(32), expire after SESSION_TOKEN_TTL_SECONDS."""

    def __init__(self, *, ttl_seconds: float = SESSION_TOKEN_TTL_SECONDS) -> None:
        """Create an empty token table.

        ``ttl_seconds`` is how long a token lives after it is issued.
        """
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._sessions: dict[bytes, _Session] = {}

    def issue(self, username: str) -> str:
        """Create and return a new token for username."""
        if not isinstance(username, str) or not username:
            raise ValueError("username must be a non-empty string")
        with self._lock:
            now = time.time()
            self._purge_expired(now)
            while True:
                token = secrets.token_urlsafe(TOKEN_BYTES)
                key = _digest(token)
                if key not in self._sessions:  # a clash is astronomically unlikely
                    break
            self._sessions[key] = _Session(username, now + self._ttl)
        return token

    def validate(self, token: str) -> str:
        """Return the username; AuthenticationError if invalid or expired."""
        if not isinstance(token, str) or not token:
            raise AuthenticationError(INVALID_TOKEN)
        key = _digest(token)
        with self._lock:
            session = self._sessions.get(key)
            if session is None:
                raise AuthenticationError(INVALID_TOKEN)
            if time.time() >= session.expires_at:
                del self._sessions[key]
                raise AuthenticationError(INVALID_TOKEN)
            return session.username

    def revoke(self, token: str) -> None:
        """Invalidate a token.

        Revoking an unknown, expired or already revoked token does nothing, so
        a repeated logout is harmless and reveals nothing.
        """
        if not isinstance(token, str):
            return
        with self._lock:
            self._sessions.pop(_digest(token), None)

    def revoke_user(self, username: str) -> int:
        """Invalidate every token of username (e.g. after a password change).

        Returns how many tokens were removed.
        """
        with self._lock:
            keys = [k for k, s in self._sessions.items() if s.username == username]
            for key in keys:
                del self._sessions[key]
        return len(keys)

    def __len__(self) -> int:
        """Number of tokens still held (expired ones may linger until purged)."""
        with self._lock:
            return len(self._sessions)

    # ----------------------------------------------------------------- internals

    def _purge_expired(self, now: float) -> None:
        """Drop expired tokens so the table cannot grow without bound. Lock held."""
        expired = [k for k, s in self._sessions.items() if now >= s.expires_at]
        for key in expired:
            del self._sessions[key]


def _digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).digest()
