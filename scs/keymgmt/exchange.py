"""Hybrid key exchange used by the handshake (Youssef, PLAN.md section 4.5)."""

from __future__ import annotations

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF
from Crypto.PublicKey.RSA import RsaKey
from Crypto.Random import get_random_bytes

from scs.config import AES_KEY_BYTES
from scs.crypto.asymmetric import rsa_decrypt, rsa_encrypt
from scs.errors import IntegrityError


def create_session_key() -> bytes:
    """Return 32 random bytes."""
    return get_random_bytes(AES_KEY_BYTES)


def wrap_session_key(server_public_key: RsaKey, session_key: bytes) -> bytes:
    """Encrypt the session key with RSA-OAEP."""
    return rsa_encrypt(server_public_key, session_key)


def unwrap_session_key(server_private_key: RsaKey, wrapped: bytes) -> bytes:
    """Decrypt a wrapped session key. IntegrityError if bad."""
    session_key = rsa_decrypt(server_private_key, wrapped)
    # Anyone can encrypt with the public key, so the size cannot be trusted.
    if len(session_key) != AES_KEY_BYTES:
        raise IntegrityError(f"the session key must be {AES_KEY_BYTES} bytes")
    return session_key


def derive_channel_keys(
    session_key: bytes, client_nonce: bytes, server_nonce: bytes
) -> tuple[bytes, bytes]:
    """HKDF-SHA256 (Crypto.Protocol.KDF.HKDF) -> (client_to_server_key, server_to_client_key),
    32 bytes each. Separate keys per direction prevent reflection attacks."""
    # The nonces are new for every connection, so the keys are too.
    client_to_server, server_to_client = HKDF(
        session_key,
        key_len=AES_KEY_BYTES,
        salt=client_nonce + server_nonce,
        hashmod=SHA256,
        num_keys=2,
        context=b"SCS1 channel keys",
    )
    return client_to_server, server_to_client
