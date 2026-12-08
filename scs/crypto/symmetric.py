"""AES-GCM / EAX authenticated encryption (Mohammed, PLAN.md section 4.1).

Every call to :func:`encrypt` creates a brand-new cipher object with a fresh random
nonce, so a nonce is never reused with the same key (PLAN.md section 2, rule 2).
Both modes are AEAD modes: the 16-byte tag authenticates the ciphertext *and* the
optional associated data (``aad``), so any change to ciphertext, tag, nonce, aad or
key makes :func:`decrypt` raise :class:`~scs.errors.IntegrityError`.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
from dataclasses import dataclass

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from scs.config import GCM_NONCE_BYTES, GCM_TAG_BYTES
from scs.errors import IntegrityError

VALID_KEY_SIZES = (16, 24, 32)
EAX_NONCE_BYTES = 16

_MODES = {"GCM": AES.MODE_GCM, "EAX": AES.MODE_EAX}
_NONCE_BYTES = {"GCM": GCM_NONCE_BYTES, "EAX": EAX_NONCE_BYTES}
_BLOB_FIELDS = ("nonce", "ciphertext", "tag")


@dataclass(frozen=True)
class EncryptedBlob:
    """Result of one encryption: nonce, ciphertext and tag."""

    nonce: bytes  # 12 bytes for GCM (16 for EAX)
    ciphertext: bytes
    tag: bytes  # 16 bytes
    mode: str = "GCM"  # "GCM" or "EAX"

    def to_dict(self) -> dict[str, str]:
        """Return the fields as base64 strings, for JSON."""
        return {
            "mode": self.mode,
            "nonce": _b64e(self.nonce),
            "ciphertext": _b64e(self.ciphertext),
            "tag": _b64e(self.tag),
        }

    @classmethod
    def from_dict(cls, d: dict[str, str]) -> EncryptedBlob:
        """Rebuild a blob from the output of to_dict.

        Raises IntegrityError if the dict is malformed (missing field, bad base64,
        unknown mode), because data that cannot even be parsed has been altered.
        """
        if not isinstance(d, dict):
            raise IntegrityError("encrypted blob must be a JSON object")
        mode = d.get("mode", "GCM")
        if mode not in _MODES:
            raise IntegrityError(f"unknown cipher mode {mode!r}")
        values: dict[str, bytes] = {}
        for field in _BLOB_FIELDS:
            text = d.get(field)
            if not isinstance(text, str):
                raise IntegrityError(f"encrypted blob is missing field {field!r}")
            try:
                values[field] = base64.b64decode(text, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise IntegrityError(f"field {field!r} is not valid base64") from exc
        return cls(mode=mode, **values)


def generate_key(size: int = 32) -> bytes:
    """Random AES key. size must be 16, 24, or 32, else ValueError."""
    if size not in VALID_KEY_SIZES:
        raise ValueError(f"AES key size must be one of {VALID_KEY_SIZES} bytes, got {size}")
    return get_random_bytes(size)


def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"", mode: str = "GCM") -> EncryptedBlob:
    """Encrypt with a fresh random nonce. aad is authenticated but not encrypted."""
    _check_key(key)
    if mode not in _MODES:
        raise ValueError(f"mode must be 'GCM' or 'EAX', got {mode!r}")
    nonce = get_random_bytes(_NONCE_BYTES[mode])
    cipher = AES.new(key, _MODES[mode], nonce=nonce, mac_len=GCM_TAG_BYTES)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return EncryptedBlob(nonce=nonce, ciphertext=ciphertext, tag=tag, mode=mode)


def decrypt(key: bytes, blob: EncryptedBlob, aad: bytes = b"") -> bytes:
    """Decrypt and verify the tag. Raises IntegrityError if anything was altered
    (ciphertext, tag, nonce, aad) or the key is wrong."""
    _check_key(key)
    if blob.mode not in _MODES:
        raise IntegrityError(f"unknown cipher mode {blob.mode!r}")
    if len(blob.tag) != GCM_TAG_BYTES or not blob.nonce:
        raise IntegrityError("authentication failed: bad tag or nonce length")
    try:
        cipher = AES.new(key, _MODES[blob.mode], nonce=blob.nonce, mac_len=GCM_TAG_BYTES)
        cipher.update(aad)
        return cipher.decrypt_and_verify(blob.ciphertext, blob.tag)
    except (ValueError, TypeError) as exc:
        # pycryptodome raises ValueError("MAC check failed") on any mismatch.
        raise IntegrityError("authentication failed: data was altered or key is wrong") from exc


def encrypt_file(key: bytes, in_path: str, out_path: str) -> None:
    """Encrypt a file at rest. Output format: JSON of EncryptedBlob.to_dict()."""
    with open(in_path, "rb") as fh:
        plaintext = fh.read()
    blob = encrypt(key, plaintext)
    _atomic_write(out_path, json.dumps(blob.to_dict()).encode("utf-8"))


def decrypt_file(key: bytes, in_path: str, out_path: str) -> None:
    """Reverse of encrypt_file. Raises IntegrityError on tampering.

    The output file is written only after the tag has verified, so a tampered
    input never produces a (partial) plaintext file.
    """
    with open(in_path, "rb") as fh:
        raw = fh.read()
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntegrityError("encrypted file is not valid JSON") from exc
    plaintext = decrypt(key, EncryptedBlob.from_dict(data))
    _atomic_write(out_path, plaintext)


# --------------------------------------------------------------------- internals


def _check_key(key: bytes) -> None:
    if not isinstance(key, bytes | bytearray) or len(key) not in VALID_KEY_SIZES:
        raise ValueError(f"AES key must be bytes of length {VALID_KEY_SIZES}")


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _atomic_write(path: str, data: bytes) -> None:
    """Write to a temp file in the same folder, then rename over the target."""
    tmp_path = f"{path}.tmp"
    with open(tmp_path, "wb") as fh:
        fh.write(data)
    os.replace(tmp_path, path)
