"""Encrypted chat history at rest."""

from __future__ import annotations

import hashlib
import json
import os
import secrets

from scs.config import PBKDF2_ITERATIONS, PBKDF2_SALT_BYTES
from scs.crypto.symmetric import EncryptedBlob, decrypt, encrypt


class EncryptedChatLog:
    """Append-only log; each line is an EncryptedBlob JSON.
    Key = PBKDF2(user password, log salt)."""

    def __init__(self, path: str, password: str) -> None:
        """Open or create the log and derive its key."""
        self.path = path
        salt_path = path + ".salt"
        if os.path.exists(salt_path):
            with open(salt_path, "rb") as f:
                salt = f.read()
        else:
            salt = secrets.token_bytes(PBKDF2_SALT_BYTES)
            with open(salt_path, "wb") as f:
                f.write(salt)
        self.key = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, 32
        )

    def append(self, entry: dict) -> None:
        """Encrypt entry and append it as one line."""
        blob = encrypt(self.key, json.dumps(entry).encode("utf-8"))
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(blob.to_dict()) + "\n")

    def read_all(self) -> list[dict]:
        """Decrypt every line. IntegrityError if any line was tampered."""
        if not os.path.exists(self.path):
            return []
        entries = []
        with open(self.path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    blob = EncryptedBlob.from_dict(json.loads(line))
                    entries.append(json.loads(decrypt(self.key, blob)))
        return entries
