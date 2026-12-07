"""Encrypted chat history at rest (Mohammed, PLAN.md section 4.7)."""

from __future__ import annotations


class EncryptedChatLog:
    """Append-only log; each line is an EncryptedBlob JSON.
    Key = PBKDF2(user password, log salt)."""

    def __init__(self, path: str, password: str) -> None:
        """Open or create the log and derive its key."""
        raise NotImplementedError

    def append(self, entry: dict) -> None:
        """Encrypt entry and append it as one line."""
        raise NotImplementedError

    def read_all(self) -> list[dict]:
        """Decrypt every line. IntegrityError if any line was tampered."""
        raise NotImplementedError
