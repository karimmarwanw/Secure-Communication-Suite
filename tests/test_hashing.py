"""Tests for scs/crypto/hashing.py (Mohammed)."""

from __future__ import annotations

import hashlib

import pytest

from scs.crypto.hashing import (
    hmac_sha256,
    sha256,
    sha256_file,
    sha256_hex,
    verify_hmac,
    verify_sha256,
)

ABC_DIGEST = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
EMPTY_DIGEST = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_sha256_nist_vector() -> None:
    # FIPS 180-4 example "abc", plus the empty string.
    assert sha256_hex(b"abc") == ABC_DIGEST
    assert sha256(b"abc") == bytes.fromhex(ABC_DIGEST)
    assert len(sha256(b"abc")) == 32
    assert sha256_hex(b"") == EMPTY_DIGEST


def test_verify_sha256() -> None:
    assert verify_sha256(b"abc", ABC_DIGEST)
    assert verify_sha256(b"abc", ABC_DIGEST.upper())
    assert not verify_sha256(b"abd", ABC_DIGEST)
    assert not verify_sha256(b"abc", EMPTY_DIGEST)
    assert not verify_sha256(b"abc", "not hex")
    assert not verify_sha256(b"abc", ABC_DIGEST[:-2])
    assert not verify_sha256(b"abc", None)  # type: ignore[arg-type]


def test_sha256_file_matches_bytes(tmp_path) -> None:
    data = bytes(range(256)) * 4000 + b"tail"
    path = tmp_path / "f.bin"
    path.write_bytes(data)
    assert sha256_file(str(path)) == sha256_hex(data)
    assert sha256_file(str(path), chunk_size=7) == sha256_hex(data)


def test_sha256_file_streams_large_file(tmp_path) -> None:
    path = tmp_path / "big.bin"
    block = b"\xab" * (1024 * 1024)
    expected = hashlib.sha256()
    with open(path, "wb") as fh:
        for _ in range(50):  # 50 MB, written and hashed in chunks
            fh.write(block)
            expected.update(block)
    assert sha256_file(str(path)) == expected.hexdigest()


def test_sha256_file_bad_chunk_size(tmp_path) -> None:
    path = tmp_path / "f.bin"
    path.write_bytes(b"x")
    with pytest.raises(ValueError):
        sha256_file(str(path), chunk_size=0)


@pytest.mark.parametrize(
    ("key", "data", "expected"),
    [
        # RFC 4231 test case 1
        (
            b"\x0b" * 20,
            b"Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        # RFC 4231 test case 2
        (
            b"Jefe",
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
    ],
)
def test_hmac_rfc4231(key: bytes, data: bytes, expected: str) -> None:
    tag = hmac_sha256(key, data)
    assert tag.hex() == expected
    assert verify_hmac(key, data, tag)


def test_verify_hmac_rejects_wrong_tag() -> None:
    key, data = b"k" * 32, b"message"
    tag = hmac_sha256(key, data)
    assert not verify_hmac(key, data, bytes([tag[0] ^ 1]) + tag[1:])
    assert not verify_hmac(key, b"messagE", tag)
    assert not verify_hmac(b"other key", data, tag)
    assert not verify_hmac(key, data, tag[:16])
    assert not verify_hmac(key, data, "not bytes")  # type: ignore[arg-type]
