"""Tests for scs/keymgmt/exchange.py (Youssef)."""

from __future__ import annotations

import hashlib
import hmac

import pytest
from Crypto.PublicKey.RSA import RsaKey

from scs.crypto.asymmetric import rsa_encrypt
from scs.errors import IntegrityError
from scs.keymgmt.exchange import (
    create_session_key,
    derive_channel_keys,
    unwrap_session_key,
    wrap_session_key,
)

SESSION_KEY = bytes(range(32))
CLIENT_NONCE = b"c" * 32
SERVER_NONCE = b"s" * 32


# ---------------------------------------------------------------- Y5: the secret key


def test_create_session_key() -> None:
    keys = {create_session_key() for _ in range(100)}
    assert len(keys) == 100  # never the same twice
    assert all(len(key) == 32 for key in keys)


# ---------------------------------------------------------------- Y5: the locked box


def test_wrap_unwrap(rsa_key: RsaKey) -> None:
    session_key = create_session_key()
    wrapped = wrap_session_key(rsa_key.publickey(), session_key)
    assert session_key not in wrapped
    assert unwrap_session_key(rsa_key, wrapped) == session_key


def test_unwrap_wrong_key(rsa_key: RsaKey, other_rsa_key: RsaKey) -> None:
    wrapped = wrap_session_key(rsa_key.publickey(), SESSION_KEY)
    with pytest.raises(IntegrityError):
        unwrap_session_key(other_rsa_key, wrapped)


def test_unwrap_tampered(rsa_key: RsaKey) -> None:
    wrapped = wrap_session_key(rsa_key.publickey(), SESSION_KEY)
    with pytest.raises(IntegrityError):
        unwrap_session_key(rsa_key, wrapped[:-1] + bytes([wrapped[-1] ^ 0x01]))


@pytest.mark.parametrize("size", [0, 16, 31, 33])
def test_unwrap_wrong_size(rsa_key: RsaKey, size: int) -> None:
    """Anyone can lock data with the public key, so the size must be checked after opening."""
    with pytest.raises(IntegrityError, match="32"):
        unwrap_session_key(rsa_key, rsa_encrypt(rsa_key.publickey(), b"k" * size))


# ---------------------------------------------------------------- Y5: one key per direction


def test_derive_channel_keys_match_and_differ() -> None:
    client = derive_channel_keys(SESSION_KEY, CLIENT_NONCE, SERVER_NONCE)
    server = derive_channel_keys(SESSION_KEY, CLIENT_NONCE, SERVER_NONCE)
    assert client == server  # both sides get the same pair
    client_to_server, server_to_client = client
    assert client_to_server != server_to_client
    assert len(client_to_server) == len(server_to_client) == 32
    assert SESSION_KEY not in client


@pytest.mark.parametrize(
    "inputs",
    [
        (b"x" * 32, CLIENT_NONCE, SERVER_NONCE),
        (SESSION_KEY, b"x" * 32, SERVER_NONCE),
        (SESSION_KEY, CLIENT_NONCE, b"x" * 32),
        (SESSION_KEY, SERVER_NONCE, CLIENT_NONCE),
    ],
    ids=["session-key", "client-nonce", "server-nonce", "swapped-nonces"],
)
def test_derive_changes_with_every_input(inputs: tuple[bytes, bytes, bytes]) -> None:
    """A new connection has new nonces, so recorded messages do not open in it."""
    original = derive_channel_keys(SESSION_KEY, CLIENT_NONCE, SERVER_NONCE)
    assert set(derive_channel_keys(*inputs)).isdisjoint(original)


def test_derive_matches_rfc5869() -> None:
    """Compute HKDF-SHA256 by hand with the standard library and compare."""

    def mac(key: bytes, data: bytes) -> bytes:
        return hmac.new(key, data, hashlib.sha256).digest()

    info = b"SCS1 channel keys"
    prk = mac(CLIENT_NONCE + SERVER_NONCE, SESSION_KEY)
    first = mac(prk, info + b"\x01")
    second = mac(prk, first + info + b"\x02")
    assert derive_channel_keys(SESSION_KEY, CLIENT_NONCE, SERVER_NONCE) == (first, second)
