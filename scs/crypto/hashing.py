"""SHA-256 and HMAC-SHA256 helpers (Mohammed, PLAN.md section 4.3)."""

from __future__ import annotations

import hashlib
import hmac


def sha256(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest of data."""
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    """Return the SHA-256 digest of data as 64 hex chars."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str, chunk_size: int = 65536) -> str:
    """Return the hex SHA-256 digest of a file, read in chunks."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


def verify_sha256(data: bytes, expected_hex: str) -> bool:
    """Constant-time check that sha256_hex(data) equals expected_hex."""
    if not isinstance(expected_hex, str):
        return False
    try:
        expected = bytes.fromhex(expected_hex)
    except ValueError:
        return False
    return hmac.compare_digest(sha256(data), expected)


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Return the 32-byte HMAC-SHA256 tag of data under key."""
    return hmac.new(key, data, hashlib.sha256).digest()


def verify_hmac(key: bytes, data: bytes, tag: bytes) -> bool:
    """Constant-time check of an HMAC-SHA256 tag."""
    if not isinstance(tag, bytes | bytearray):
        return False
    return hmac.compare_digest(hmac_sha256(key, data), bytes(tag))
