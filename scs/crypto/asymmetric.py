"""RSA key generation, OAEP encryption, PSS signatures (Youssef, PLAN.md section 4.4).

hybrid_encrypt / hybrid_decrypt are written by Mohammed (task M6).
"""

from __future__ import annotations

import base64
import binascii

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.PublicKey.RSA import RsaKey
from Crypto.Signature import pss

from scs.crypto.hashing import sha256
from scs.crypto.symmetric import EncryptedBlob, decrypt, encrypt, generate_key
from scs.errors import IntegrityError, KeyStoreError

MIN_RSA_BITS = 2048


def generate_rsa_keypair(bits: int = 2048) -> RsaKey:
    """Returns the private key; public part is key.publickey(). bits >= 2048."""
    if bits < MIN_RSA_BITS:
        raise ValueError(f"RSA keys must be at least {MIN_RSA_BITS} bits, got {bits}")
    return RSA.generate(bits)


def rsa_encrypt(public_key: RsaKey, data: bytes) -> bytes:
    """RSA-OAEP with SHA-256. Max data length for 2048-bit key = 190 bytes;
    longer input raises ValueError (use hybrid encryption for long data)."""
    # hashAlgo must be explicit: pycryptodome defaults to SHA-1.
    return PKCS1_OAEP.new(public_key, hashAlgo=SHA256).encrypt(data)


def rsa_decrypt(private_key: RsaKey, ciphertext: bytes) -> bytes:
    """Raises IntegrityError on wrong key or corrupted ciphertext."""
    try:
        return PKCS1_OAEP.new(private_key, hashAlgo=SHA256).decrypt(ciphertext)
    except ValueError as exc:
        # One message for every cause, so an attacker learns nothing from the error.
        raise IntegrityError("RSA decryption failed: wrong key or corrupted data") from exc


def sign(private_key: RsaKey, data: bytes) -> bytes:
    """RSA-PSS with SHA-256 over data."""
    return pss.new(private_key).sign(SHA256.new(data))


def verify_signature(public_key: RsaKey, data: bytes, signature: bytes) -> bool:
    """True if valid, False otherwise. Never raises on a bad signature."""
    try:
        pss.new(public_key).verify(SHA256.new(data), signature)
    except ValueError:
        return False
    return True


def public_key_to_pem(public_key: RsaKey) -> bytes:
    """Export a public key as PEM bytes."""
    # publickey() drops the private half, in case a private key is passed by mistake.
    return public_key.publickey().export_key("PEM")


def public_key_from_pem(pem: bytes) -> RsaKey:
    """Import a public key from PEM bytes. Raises KeyStoreError if invalid,
    if it is a private key, or if it is smaller than 2048 bits."""
    try:
        key = RSA.import_key(pem)
    except (ValueError, IndexError, TypeError) as exc:
        raise KeyStoreError("not a valid RSA public key") from exc
    if key.has_private():
        raise KeyStoreError("expected a public key, got a private key")
    # The PEM may come from the network, so a weak key must not be accepted.
    if key.size_in_bits() < MIN_RSA_BITS:
        raise KeyStoreError(f"RSA keys must be at least {MIN_RSA_BITS} bits")
    return key


def fingerprint(public_key: RsaKey) -> str:
    """SHA-256 of the DER public key, as 'AB:CD:...' (first 16 bytes) for display."""
    digest = sha256(public_key.publickey().export_key("DER"))
    return digest[:16].hex(":").upper()


def hybrid_encrypt(public_key: RsaKey, plaintext: bytes) -> dict[str, str]:
    """Encrypt arbitrary-length data: new AES key, AES-GCM the data, RSA-OAEP the key.
    Returns {"wrapped_key","nonce","ciphertext","tag"} base64."""
    aes_key = generate_key()
    blob = encrypt(aes_key, plaintext)
    return {
        "wrapped_key": base64.b64encode(rsa_encrypt(public_key, aes_key)).decode("ascii"),
        "nonce": base64.b64encode(blob.nonce).decode("ascii"),
        "ciphertext": base64.b64encode(blob.ciphertext).decode("ascii"),
        "tag": base64.b64encode(blob.tag).decode("ascii"),
    }


def hybrid_decrypt(private_key: RsaKey, envelope: dict[str, str]) -> bytes:
    """Reverse of hybrid_encrypt. Raises IntegrityError on tampering or wrong key."""
    try:
        wrapped_key, nonce, ciphertext, tag = (
            base64.b64decode(envelope[field], validate=True)
            for field in ("wrapped_key", "nonce", "ciphertext", "tag")
        )
    except (KeyError, TypeError, binascii.Error, ValueError) as exc:
        raise IntegrityError("hybrid envelope is malformed") from exc
    aes_key = rsa_decrypt(private_key, wrapped_key)
    return decrypt(aes_key, EncryptedBlob(nonce=nonce, ciphertext=ciphertext, tag=tag))
