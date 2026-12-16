"""Tests for scs/crypto/worker.py."""

from __future__ import annotations

import dataclasses
import queue

from scs.crypto.symmetric import decrypt, generate_key
from scs.crypto.worker import DecryptionWorker, EncryptionWorker
from scs.errors import IntegrityError


def test_worker_order_and_count():
    plaintext_queue, ciphertext_queue = queue.Queue(), queue.Queue()
    worker = EncryptionWorker(plaintext_queue, ciphertext_queue)
    worker.start()
    messages = [f"message {i}".encode() for i in range(100)]
    for m in messages:
        plaintext_queue.put(m)
    plaintext_queue.put(None)
    worker.join(timeout=2)

    blobs = [ciphertext_queue.get_nowait() for _ in range(100)]
    assert ciphertext_queue.empty()
    assert [decrypt(worker.key, b) for b in blobs] == messages


def test_worker_stop_signal():
    plaintext_queue = queue.Queue()
    worker = EncryptionWorker(plaintext_queue, queue.Queue())
    worker.start()
    plaintext_queue.put(None)
    worker.join(timeout=2)
    assert not worker.is_alive()


def test_decryption_worker_reports_tamper():
    key = generate_key()
    plaintext_queue, ciphertext_queue = queue.Queue(), queue.Queue()
    encryptor = EncryptionWorker(plaintext_queue, ciphertext_queue, key=key)
    encryptor.start()
    for m in (b"first", b"second", b"third"):
        plaintext_queue.put(m)
    plaintext_queue.put(None)
    encryptor.join(timeout=2)
    blobs = [ciphertext_queue.get_nowait() for _ in range(3)]
    tampered = bytes([blobs[1].ciphertext[0] ^ 1]) + blobs[1].ciphertext[1:]
    blobs[1] = dataclasses.replace(blobs[1], ciphertext=tampered)

    in_queue, out_queue = queue.Queue(), queue.Queue()
    decryptor = DecryptionWorker(in_queue, out_queue, key=key)
    decryptor.start()
    for b in blobs:
        in_queue.put(b)
    in_queue.put(None)
    decryptor.join(timeout=2)

    assert not decryptor.is_alive()
    assert out_queue.get_nowait() == b"first"
    assert isinstance(out_queue.get_nowait(), IntegrityError)
    assert out_queue.get_nowait() == b"third"
