"""RSA key generation, OAEP encryption, PSS signatures (Youssef, PLAN.md section 4.4).

hybrid_encrypt / hybrid_decrypt are written by Mohammed (task M6).
"""

from __future__ import annotations

from Crypto.PublicKey.RSA import RsaKey


def generate_rsa_keypair(bits: int = 2048) -> RsaKey:
    """Returns the private key; public part is key.publickey(). bits >= 2048."""
    raise NotImplementedError


def rsa_encrypt(public_key: RsaKey, data: bytes) -> bytes:
    """RSA-OAEP with SHA-256. Max data length for 2048-bit key = 190 bytes;
    longer input raises ValueError (use hybrid encryption for long data)."""
    raise NotImplementedError


def rsa_decrypt(private_key: RsaKey, ciphertext: bytes) -> bytes:
    """Raises IntegrityError on wrong key or corrupted ciphertext."""
    raise NotImplementedError


def sign(private_key: RsaKey, data: bytes) -> bytes:
    """RSA-PSS with SHA-256 over data."""
    raise NotImplementedError


def verify_signature(public_key: RsaKey, data: bytes, signature: bytes) -> bool:
    """True if valid, False otherwise. Never raises on a bad signature."""
    raise NotImplementedError


def public_key_to_pem(public_key: RsaKey) -> bytes:
    """Export a public key as PEM bytes."""
    raise NotImplementedError


def public_key_from_pem(pem: bytes) -> RsaKey:
    """Import a public key from PEM bytes. Raises KeyStoreError if invalid."""
    raise NotImplementedError


def fingerprint(public_key: RsaKey) -> str:
    """SHA-256 of the DER public key, as 'AB:CD:...' (first 16 bytes) for display."""
    raise NotImplementedError


def hybrid_encrypt(public_key: RsaKey, plaintext: bytes) -> dict[str, str]:
    """Encrypt arbitrary-length data: new AES key, AES-GCM the data, RSA-OAEP the key.
    Returns {"wrapped_key","nonce","ciphertext","tag"} base64."""
    raise NotImplementedError


def hybrid_decrypt(private_key: RsaKey, envelope: dict[str, str]) -> bytes:
    """Reverse of hybrid_encrypt. Raises IntegrityError on tampering or wrong key."""
    raise NotImplementedError
