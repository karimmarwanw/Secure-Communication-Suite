"""Tests for scs/crypto/asymmetric.py (Youssef)."""

from __future__ import annotations

import pytest
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey.RSA import RsaKey
from Crypto.Signature import pss

from scs.crypto.asymmetric import (
    generate_rsa_keypair,
    rsa_decrypt,
    rsa_encrypt,
    sign,
    verify_signature,
)
from scs.errors import IntegrityError

OAEP_MAX_BYTES = 190  # 2048-bit key with SHA-256: 256 - 2 * 32 - 2


def _flip_last_bit(data: bytes) -> bytes:
    return data[:-1] + bytes([data[-1] ^ 0x01])


# ---------------------------------------------------------------- Y1: key generation


def test_keygen_returns_private_key() -> None:
    key = generate_rsa_keypair()
    assert key.has_private()
    assert key.size_in_bits() == 2048
    assert not key.publickey().has_private()


@pytest.mark.parametrize("bits", [0, 512, 1024, 2047])
def test_keygen_min_bits(bits: int) -> None:
    with pytest.raises(ValueError, match="2048"):
        generate_rsa_keypair(bits)


@pytest.mark.slow
def test_keygen_3072() -> None:
    assert generate_rsa_keypair(3072).size_in_bits() == 3072


# ---------------------------------------------------------------- Y1: OAEP encryption


@pytest.mark.parametrize("size", [0, 1, 32, OAEP_MAX_BYTES])
def test_oaep_roundtrip(rsa_key: RsaKey, size: int) -> None:
    data = b"k" * size
    ciphertext = rsa_encrypt(rsa_key.publickey(), data)
    assert len(ciphertext) == 256
    assert rsa_decrypt(rsa_key, ciphertext) == data


def test_oaep_randomized(rsa_key: RsaKey) -> None:
    public = rsa_key.publickey()
    assert rsa_encrypt(public, b"same data") != rsa_encrypt(public, b"same data")


def test_oaep_uses_sha256(rsa_key: RsaKey) -> None:
    """The plan fixes SHA-256; pycryptodome would silently default to SHA-1."""
    ciphertext = rsa_encrypt(rsa_key.publickey(), b"secret")
    assert PKCS1_OAEP.new(rsa_key, hashAlgo=SHA256).decrypt(ciphertext) == b"secret"


def test_oaep_too_long(rsa_key: RsaKey) -> None:
    with pytest.raises(ValueError):
        rsa_encrypt(rsa_key.publickey(), b"x" * (OAEP_MAX_BYTES + 1))


def test_oaep_wrong_key(rsa_key: RsaKey, other_rsa_key: RsaKey) -> None:
    ciphertext = rsa_encrypt(rsa_key.publickey(), b"secret")
    with pytest.raises(IntegrityError):
        rsa_decrypt(other_rsa_key, ciphertext)


def test_oaep_corrupted_ciphertext(rsa_key: RsaKey) -> None:
    ciphertext = rsa_encrypt(rsa_key.publickey(), b"secret")
    for bad in (_flip_last_bit(ciphertext), ciphertext[:-1], ciphertext + b"\x00", b""):
        with pytest.raises(IntegrityError):
            rsa_decrypt(rsa_key, bad)


# ---------------------------------------------------------------- Y1: PSS signatures


@pytest.mark.parametrize("size", [0, 11, 10_000])
def test_sign_verify(rsa_key: RsaKey, size: int) -> None:
    data = b"d" * size
    assert verify_signature(rsa_key.publickey(), data, sign(rsa_key, data)) is True


def test_sign_uses_pss_with_sha256(rsa_key: RsaKey) -> None:
    signature = sign(rsa_key, b"data")
    pss.new(rsa_key.publickey()).verify(SHA256.new(b"data"), signature)  # raises if not PSS


def test_verify_tampered_data(rsa_key: RsaKey) -> None:
    signature = sign(rsa_key, b"pay Sara 10")
    assert verify_signature(rsa_key.publickey(), b"pay Sara 90", signature) is False


def test_verify_tampered_signature(rsa_key: RsaKey) -> None:
    signature = sign(rsa_key, b"data")
    for bad in (_flip_last_bit(signature), signature[:-1], signature + b"\x00", b"", b"junk"):
        assert verify_signature(rsa_key.publickey(), b"data", bad) is False


def test_verify_wrong_key(rsa_key: RsaKey, other_rsa_key: RsaKey) -> None:
    signature = sign(rsa_key, b"data")
    assert verify_signature(other_rsa_key.publickey(), b"data", signature) is False
