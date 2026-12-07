"""Threaded encryption / decryption workers (Mohammed, PLAN.md section 4.2)."""

from __future__ import annotations

import queue
import threading


class EncryptionWorker(threading.Thread):
    """Spec skeleton, fixed: new nonce per message.
    Reads bytes from plaintext_queue; None is the stop signal.
    Puts EncryptedBlob objects on ciphertext_queue, in the same order."""

    def __init__(
        self,
        plaintext_queue: queue.Queue,
        ciphertext_queue: queue.Queue,
        key: bytes | None = None,
        aad: bytes = b"",
    ) -> None:
        """Store the queues; key defaults to generate_key() and is kept as self.key."""
        super().__init__(daemon=True)
        raise NotImplementedError

    def run(self) -> None:
        """Encrypt items until the None stop signal is read."""
        raise NotImplementedError


class DecryptionWorker(threading.Thread):
    """Mirror of EncryptionWorker. Puts plaintext bytes, or an IntegrityError
    instance (not raised) if a blob fails verification."""

    def __init__(
        self,
        ciphertext_queue: queue.Queue,
        plaintext_queue: queue.Queue,
        key: bytes,
        aad: bytes = b"",
    ) -> None:
        """Store the queues and key."""
        super().__init__(daemon=True)
        raise NotImplementedError

    def run(self) -> None:
        """Decrypt items until the None stop signal is read."""
        raise NotImplementedError
