"""Threaded encryption / decryption workers."""

from __future__ import annotations

import queue
import threading

from scs.crypto.symmetric import decrypt, encrypt, generate_key
from scs.errors import IntegrityError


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
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue
        self.key = generate_key() if key is None else key
        self.aad = aad

    def run(self) -> None:
        """Encrypt items until the None stop signal is read."""
        while True:
            item = self.plaintext_queue.get()
            if item is None:
                break
            self.ciphertext_queue.put(encrypt(self.key, item, self.aad))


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
        self.ciphertext_queue = ciphertext_queue
        self.plaintext_queue = plaintext_queue
        self.key = key
        self.aad = aad

    def run(self) -> None:
        """Decrypt items until the None stop signal is read."""
        while True:
            blob = self.ciphertext_queue.get()
            if blob is None:
                break
            try:
                self.plaintext_queue.put(decrypt(self.key, blob, self.aad))
            except IntegrityError as exc:
                self.plaintext_queue.put(exc)
