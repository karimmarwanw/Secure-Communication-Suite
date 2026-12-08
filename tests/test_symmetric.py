"""Tests for scs/crypto/symmetric.py (Mohammed)."""

from __future__ import annotations

import base64
import dataclasses
import json

import pytest

from scs.crypto.symmetric import (
    EncryptedBlob,
    decrypt,
    decrypt_file,
    encrypt,
    encrypt_file,
    generate_key,
)
from scs.errors import IntegrityError


def _flip_first_bit(data: bytes) -> bytes:
    return bytes([data[0] ^ 0x01]) + data[1:]


@pytest.fixture
def key() -> bytes:
    return generate_key()


# ---------------------------------------------------------------- M1: keys and round trips


@pytest.mark.parametrize("size", [0, 1, 1024 * 1024])
def test_roundtrip_sizes(key: bytes, size: int) -> None:
    plaintext = bytes(range(256)) * (size // 256) + b"x" * (size % 256)
    blob = encrypt(key, plaintext)
    assert decrypt(key, blob) == plaintext
    assert len(blob.nonce) == 12 and len(blob.tag) == 16 and blob.mode == "GCM"


@pytest.mark.parametrize("size", [16, 24, 32])
def test_generate_key_sizes(size: int) -> None:
    k = generate_key(size)
    assert len(k) == size
    assert decrypt(k, encrypt(k, b"hello")) == b"hello"


@pytest.mark.parametrize("size", [0, 8, 15, 33, 64])
def test_invalid_key_size(size: int) -> None:
    with pytest.raises(ValueError):
        generate_key(size)
    with pytest.raises(ValueError):
        encrypt(b"k" * size, b"data")


def test_wrong_key_fails(key: bytes) -> None:
    blob = encrypt(key, b"secret message")
    with pytest.raises(IntegrityError):
        decrypt(generate_key(), blob)


def test_tampered_ciphertext_fails(key: bytes) -> None:
    blob = encrypt(key, b"secret message")
    bad = dataclasses.replace(blob, ciphertext=_flip_first_bit(blob.ciphertext))
    with pytest.raises(IntegrityError):
        decrypt(key, bad)


def test_tampered_tag_fails(key: bytes) -> None:
    blob = encrypt(key, b"secret message")
    with pytest.raises(IntegrityError):
        decrypt(key, dataclasses.replace(blob, tag=_flip_first_bit(blob.tag)))
    with pytest.raises(IntegrityError):
        decrypt(key, dataclasses.replace(blob, tag=blob.tag[:8]))


def test_tampered_nonce_fails(key: bytes) -> None:
    blob = encrypt(key, b"secret message")
    with pytest.raises(IntegrityError):
        decrypt(key, dataclasses.replace(blob, nonce=_flip_first_bit(blob.nonce)))


def test_tampered_aad_fails(key: bytes) -> None:
    blob = encrypt(key, b"secret message", aad=b"SCS1|c2s|1")
    assert decrypt(key, blob, aad=b"SCS1|c2s|1") == b"secret message"
    with pytest.raises(IntegrityError):
        decrypt(key, blob, aad=b"SCS1|c2s|2")
    with pytest.raises(IntegrityError):
        decrypt(key, blob)


def test_nonce_unique(key: bytes) -> None:
    blobs = [encrypt(key, b"same plaintext") for _ in range(100)]
    assert len({b.nonce for b in blobs}) == 100
    assert len({b.ciphertext for b in blobs}) == 100


def test_eax_mode_roundtrip(key: bytes) -> None:
    blob = encrypt(key, b"eax message", aad=b"hdr", mode="EAX")
    assert blob.mode == "EAX" and len(blob.nonce) == 16
    assert decrypt(key, blob, aad=b"hdr") == b"eax message"
    with pytest.raises(IntegrityError):
        decrypt(key, dataclasses.replace(blob, ciphertext=_flip_first_bit(blob.ciphertext)), b"hdr")


def test_invalid_mode(key: bytes) -> None:
    with pytest.raises(ValueError):
        encrypt(key, b"data", mode="ECB")


# ---------------------------------------------------------------- M2: dict / JSON form


@pytest.mark.parametrize("mode", ["GCM", "EAX"])
def test_blob_dict_roundtrip(key: bytes, mode: str) -> None:
    blob = encrypt(key, b"to json and back", mode=mode)
    d = json.loads(json.dumps(blob.to_dict()))
    assert set(d) == {"mode", "nonce", "ciphertext", "tag"}
    assert all(isinstance(v, str) for v in d.values())
    again = EncryptedBlob.from_dict(d)
    assert again == blob
    assert decrypt(key, again) == b"to json and back"


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"mode": "GCM", "nonce": "AAAA", "ciphertext": "AAAA"},
        {"mode": "GCM", "nonce": "not base64!", "ciphertext": "AAAA", "tag": "AAAA"},
        {"mode": "XYZ", "nonce": "AAAA", "ciphertext": "AAAA", "tag": "AAAA"},
        ["not", "a", "dict"],
    ],
)
def test_blob_from_dict_rejects_malformed(bad: object) -> None:
    with pytest.raises(IntegrityError):
        EncryptedBlob.from_dict(bad)  # type: ignore[arg-type]


# ---------------------------------------------------------------- M3: files at rest


def test_file_roundtrip(key: bytes, tmp_path) -> None:
    plain = b"Top secret file contents. " * 1000
    src, enc, out = tmp_path / "a.txt", tmp_path / "a.enc", tmp_path / "a.out"
    src.write_bytes(plain)
    encrypt_file(key, str(src), str(enc))
    raw = enc.read_bytes()
    assert b"Top secret" not in raw
    json.loads(raw)  # output is JSON of EncryptedBlob.to_dict()
    decrypt_file(key, str(enc), str(out))
    assert out.read_bytes() == plain


def test_file_tamper(key: bytes, tmp_path) -> None:
    src, enc, out = tmp_path / "a.txt", tmp_path / "a.enc", tmp_path / "a.out"
    src.write_bytes(b"important data")
    encrypt_file(key, str(src), str(enc))
    d = json.loads(enc.read_bytes())
    ct = bytearray(base64.b64decode(d["ciphertext"]))
    ct[0] ^= 0x01
    d["ciphertext"] = base64.b64encode(bytes(ct)).decode("ascii")
    enc.write_text(json.dumps(d))
    with pytest.raises(IntegrityError):
        decrypt_file(key, str(enc), str(out))
    assert not out.exists()


def test_file_garbage_rejected(key: bytes, tmp_path) -> None:
    enc, out = tmp_path / "a.enc", tmp_path / "a.out"
    enc.write_bytes(b"\xff\xfe not json")
    with pytest.raises(IntegrityError):
        decrypt_file(key, str(enc), str(out))
