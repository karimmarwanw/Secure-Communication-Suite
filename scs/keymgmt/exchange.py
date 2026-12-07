"""Hybrid key exchange used by the handshake (Youssef, PLAN.md section 4.5)."""

from __future__ import annotations

from Crypto.PublicKey.RSA import RsaKey


def create_session_key() -> bytes:
    """Return 32 random bytes."""
    raise NotImplementedError


def wrap_session_key(server_public_key: RsaKey, session_key: bytes) -> bytes:
    """Encrypt the session key with RSA-OAEP."""
    raise NotImplementedError


def unwrap_session_key(server_private_key: RsaKey, wrapped: bytes) -> bytes:
    """Decrypt a wrapped session key. IntegrityError if bad."""
    raise NotImplementedError


def derive_channel_keys(
    session_key: bytes, client_nonce: bytes, server_nonce: bytes
) -> tuple[bytes, bytes]:
    """HKDF-SHA256 (Crypto.Protocol.KDF.HKDF) -> (client_to_server_key, server_to_client_key),
    32 bytes each. Separate keys per direction prevent reflection attacks."""
    raise NotImplementedError
