"""AES-GCM / EAX authenticated encryption (Mohammed, PLAN.md section 4.1)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class EncryptedBlob:
    """Result of one encryption: nonce, ciphertext and tag."""

    nonce: bytes  # 12 bytes for GCM (16 for EAX)
    ciphertext: bytes
    tag: bytes  # 16 bytes
    mode: str = "GCM"  # "GCM" or "EAX"

    def to_dict(self) -> dict[str, str]:
        """Return the fields as base64 strings, for JSON."""
        raise NotImplementedError

    @classmethod
    def from_dict(cls, d: dict[str, str]) -> EncryptedBlob:
        """Rebuild a blob from the output of to_dict."""
        raise NotImplementedError


def generate_key(size: int = 32) -> bytes:
    """Random AES key. size must be 16, 24, or 32, else ValueError."""
    raise NotImplementedError


def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"", mode: str = "GCM") -> EncryptedBlob:
    """Encrypt with a fresh random nonce. aad is authenticated but not encrypted."""
    raise NotImplementedError


def decrypt(key: bytes, blob: EncryptedBlob, aad: bytes = b"") -> bytes:
    """Decrypt and verify the tag. Raises IntegrityError if anything was altered
    (ciphertext, tag, nonce, aad) or the key is wrong."""
    raise NotImplementedError


def encrypt_file(key: bytes, in_path: str, out_path: str) -> None:
    """Encrypt a file at rest. Output format: JSON of EncryptedBlob.to_dict()."""
    raise NotImplementedError


def decrypt_file(key: bytes, in_path: str, out_path: str) -> None:
    """Reverse of encrypt_file. Raises IntegrityError on tampering."""
    raise NotImplementedError
