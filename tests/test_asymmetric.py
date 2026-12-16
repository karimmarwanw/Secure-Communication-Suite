"""Tests for scs/crypto/asymmetric.py (Youssef)."""

from __future__ import annotations

import os

import pytest
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC, RSA
from Crypto.PublicKey.RSA import RsaKey
from Crypto.Signature import pss

from scs.crypto.asymmetric import (
    fingerprint,
    generate_rsa_keypair,
    hybrid_decrypt,
    hybrid_encrypt,
    public_key_from_pem,
    public_key_to_pem,
    rsa_decrypt,
    rsa_encrypt,
    sign,
    verify_signature,
)
from scs.errors import IntegrityError, KeyStoreError

OAEP_MAX_BYTES = 190  # 2048-bit key with SHA-256: 256 - 2 * 32 - 2

# Known answer made with the openssl command line, not with our own code:
#   openssl rsa -pubin -in key.pem -outform DER | openssl dgst -sha256
OPENSSL_PUBLIC_PEM = b"""-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtGIvmkQX7OgnQVW6SYqN
cUbY16Fv6nwVAm4U/UW3e8PZ4edp6bdjoimJGeeZrfgx50lT5UI6JNyKDnDUjPAT
Pd3WSwpwll/kYnTucIiTRZ5hvdqiCQ9PeUu7Isbw2jLkn3apU5/7LmAddlymtecC
fzC1QUSkegkZixGhPbOKRrtgjmjA0jQUNONrQusYXNTDjuuotDEkSHLn7shhnQAM
fEaBwDm96kcDNL/iSJdMIknogjslEwCLGwFeEs+8HlNyiOmxMTs2LUGgAJHvNLA5
96J9RZ3ENVzWRBGDa2KjZBPeq+ibw43dz1ZkCvEjqn3S8PME6T5ow6A6wKmdcA03
awIDAQAB
-----END PUBLIC KEY-----
"""
OPENSSL_FINGERPRINT = "DD:69:43:A2:5B:15:34:EB:14:79:6C:0C:CB:6B:71:D3"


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


# ---------------------------------------------------------------- Y2: PEM format


def test_pem_roundtrip(rsa_key: RsaKey) -> None:
    pem = public_key_to_pem(rsa_key.publickey())
    assert isinstance(pem, bytes)
    assert pem.startswith(b"-----BEGIN PUBLIC KEY-----")
    assert public_key_from_pem(pem) == rsa_key.publickey()


def test_pem_never_leaks_private_key(rsa_key: RsaKey) -> None:
    """Passing the private key by mistake must still export only the public half."""
    assert public_key_to_pem(rsa_key) == public_key_to_pem(rsa_key.publickey())


def test_pem_from_openssl_loads() -> None:
    key = public_key_from_pem(OPENSSL_PUBLIC_PEM)
    assert key.size_in_bits() == 2048
    assert not key.has_private()


@pytest.mark.parametrize(
    "pem",
    [
        b"",
        b"not a key",
        b"\xff\xfe\x00\x01",
        OPENSSL_PUBLIC_PEM[:200],
        OPENSSL_PUBLIC_PEM.replace(b"MIIB", b"AAAA"),
    ],
    ids=["empty", "text", "binary", "cut-off", "corrupted"],
)
def test_pem_invalid(pem: bytes) -> None:
    with pytest.raises(KeyStoreError):
        public_key_from_pem(pem)


def test_pem_rejects_private_key(rsa_key: RsaKey) -> None:
    """A private key must never arrive where a public key is expected."""
    with pytest.raises(KeyStoreError, match="got a private key"):
        public_key_from_pem(rsa_key.export_key("PEM"))


def test_pem_rejects_weak_key() -> None:
    weak = RSA.generate(1024).publickey().export_key("PEM")
    with pytest.raises(KeyStoreError, match="2048"):
        public_key_from_pem(weak)


def test_pem_rejects_other_key_types() -> None:
    ecc_pem = ECC.generate(curve="P-256").public_key().export_key(format="PEM")
    with pytest.raises(KeyStoreError):
        public_key_from_pem(ecc_pem.encode())


# ---------------------------------------------------------------- Y2: fingerprint


def test_fingerprint_known_answer() -> None:
    assert fingerprint(public_key_from_pem(OPENSSL_PUBLIC_PEM)) == OPENSSL_FINGERPRINT


def test_fingerprint_stable(rsa_key: RsaKey) -> None:
    """Same key, same fingerprint: before and after a trip through PEM."""
    received = public_key_from_pem(public_key_to_pem(rsa_key.publickey()))
    assert fingerprint(received) == fingerprint(rsa_key.publickey())


def test_fingerprint_same_for_private_and_public(rsa_key: RsaKey) -> None:
    """The server fingerprints its own key; the client fingerprints the public half."""
    assert fingerprint(rsa_key) == fingerprint(rsa_key.publickey())


def test_fingerprint_differs_between_keys(rsa_key: RsaKey, other_rsa_key: RsaKey) -> None:
    assert fingerprint(rsa_key.publickey()) != fingerprint(other_rsa_key.publickey())


def test_hybrid_roundtrip_large(rsa_key: RsaKey) -> None:
    data = os.urandom(10 * 1024)
    envelope = hybrid_encrypt(rsa_key.publickey(), data)
    assert hybrid_decrypt(rsa_key, envelope) == data


def test_hybrid_wrong_key(rsa_key: RsaKey, other_rsa_key: RsaKey) -> None:
    envelope = hybrid_encrypt(rsa_key.publickey(), b"secret")
    with pytest.raises(IntegrityError):
        hybrid_decrypt(other_rsa_key, envelope)
