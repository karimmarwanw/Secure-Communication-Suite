"""SHA-256 and HMAC-SHA256 helpers (Mohammed, PLAN.md section 4.3)."""

from __future__ import annotations


def sha256(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest of data."""
    raise NotImplementedError


def sha256_hex(data: bytes) -> str:
    """Return the SHA-256 digest of data as 64 hex chars."""
    raise NotImplementedError


def sha256_file(path: str, chunk_size: int = 65536) -> str:
    """Return the hex SHA-256 digest of a file, read in chunks."""
    raise NotImplementedError


def verify_sha256(data: bytes, expected_hex: str) -> bool:
    """Constant-time check that sha256_hex(data) equals expected_hex."""
    raise NotImplementedError


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Return the 32-byte HMAC-SHA256 tag of data under key."""
    raise NotImplementedError


def verify_hmac(key: bytes, data: bytes, tag: bytes) -> bool:
    """Constant-time check of an HMAC-SHA256 tag."""
    raise NotImplementedError
