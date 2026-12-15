"""Message types and handshake logic (Adam, PLAN.md sections 4.7 and 6).

    server -> client  HELLO         public key, server nonce, version
    client -> server  KEY_EXCHANGE  RSA-wrapped session key, client nonce
    server -> client  KEY_ACK       signature over both messages above

The signature proves that the server owns the key and that nobody changed the messages.
If a handshake fails, the caller closes the socket.
"""

from __future__ import annotations

import base64
import json
import socket

from Crypto.PublicKey.RSA import RsaKey
from Crypto.Random import get_random_bytes

from scs.crypto.asymmetric import (
    fingerprint,
    public_key_from_pem,
    public_key_to_pem,
    sign,
    verify_signature,
)
from scs.crypto.hashing import sha256
from scs.errors import IntegrityError, KeyStoreError, ProtocolError
from scs.keymgmt.exchange import (
    create_session_key,
    derive_channel_keys,
    unwrap_session_key,
    wrap_session_key,
)
from scs.keymgmt.keystore import KnownHosts
from scs.net.framing import recv_frame, send_frame
from scs.net.secure_channel import REKEY, SecureChannel  # noqa: F401 (REKEY is a message type too)

VERSION = "SCS1"
NONCE_BYTES = 32

# Plaintext handshake
HELLO = "HELLO"
KEY_EXCHANGE = "KEY_EXCHANGE"
KEY_ACK = "KEY_ACK"

# Encrypted from here on
REGISTER = "REGISTER"
LOGIN = "LOGIN"
CERT_LOGIN_START = "CERT_LOGIN_START"
CERT_CHALLENGE = "CERT_CHALLENGE"
CERT_LOGIN = "CERT_LOGIN"
AUTH_OK = "AUTH_OK"
AUTH_FAIL = "AUTH_FAIL"
CHAT = "CHAT"
BROADCAST = "BROADCAST"
USERS = "USERS"
LOGOUT = "LOGOUT"
ERROR = "ERROR"


def client_handshake(
    sock: socket.socket, known_hosts: KnownHosts, host: str, port: int
) -> SecureChannel:
    """Run the client side of the handshake and return the secure channel.

    A new server is trusted and remembered (trust on first use). ProtocolError if the key of
    a known server changed; IntegrityError if the server cannot prove it owns the key."""
    hello = _recv_message(sock, HELLO)
    if hello.get("version") != VERSION:
        raise ProtocolError(f"unsupported protocol version {hello.get('version')!r}")
    server_nonce = _nonce_field(hello, "server_nonce")
    try:
        server_key = public_key_from_pem(_text_field(hello, "server_pub_pem").encode("utf-8"))
    except (KeyStoreError, UnicodeEncodeError) as exc:
        raise ProtocolError("the server sent an invalid public key") from exc

    fp = fingerprint(server_key)
    trust = known_hosts.check(host, port, fp)
    if trust == "mismatch":
        raise ProtocolError(
            f"WARNING: THE KEY OF {host}:{port} HAS CHANGED! Someone may be intercepting the "
            f"connection, or the server key was rotated. New fingerprint: {fp}. Nothing was sent."
        )

    session_key = create_session_key()
    client_nonce = get_random_bytes(NONCE_BYTES)
    key_exchange = {
        "type": KEY_EXCHANGE,
        "wrapped_key": _b64e(wrap_session_key(server_key, session_key)),
        "client_nonce": _b64e(client_nonce),
    }
    send_frame(sock, key_exchange)

    signature = _bytes_field(_recv_message(sock, KEY_ACK), "signature")
    if not verify_signature(server_key, _transcript_hash(hello, key_exchange), signature):
        raise IntegrityError("the server could not prove that it owns its key")
    if trust == "new":  # only now: anyone can send a copy of a public key
        known_hosts.remember(host, port, fp)

    c2s, s2c = derive_channel_keys(session_key, client_nonce, server_nonce)
    return SecureChannel(sock, send_key=c2s, recv_key=s2c, is_server=False)


def server_handshake(sock: socket.socket, server_private_key: RsaKey) -> SecureChannel:
    """Run the server side of the handshake and return the secure channel.

    ProtocolError if a message is malformed; IntegrityError if the session key was altered."""
    server_nonce = get_random_bytes(NONCE_BYTES)
    hello = {
        "type": HELLO,
        "version": VERSION,
        "server_pub_pem": public_key_to_pem(server_private_key).decode("ascii"),
        "server_nonce": _b64e(server_nonce),
    }
    send_frame(sock, hello)

    key_exchange = _recv_message(sock, KEY_EXCHANGE)
    client_nonce = _nonce_field(key_exchange, "client_nonce")
    session_key = unwrap_session_key(server_private_key, _bytes_field(key_exchange, "wrapped_key"))

    signature = sign(server_private_key, _transcript_hash(hello, key_exchange))
    send_frame(sock, {"type": KEY_ACK, "signature": _b64e(signature)})

    c2s, s2c = derive_channel_keys(session_key, client_nonce, server_nonce)
    return SecureChannel(sock, send_key=s2c, recv_key=c2s, is_server=True)


def _transcript_hash(hello: dict, key_exchange: dict) -> bytes:
    """SHA-256 over both messages. Sorted keys give both sides the same bytes."""
    return sha256(
        b"".join(
            json.dumps(msg, sort_keys=True, separators=(",", ":")).encode("utf-8")
            for msg in (hello, key_exchange)
        )
    )


def _recv_message(sock: socket.socket, expected_type: str) -> dict:
    msg = recv_frame(sock)
    if msg.get("type") != expected_type:
        raise ProtocolError(f"expected {expected_type}, got {msg.get('type')!r}")
    # Very deep nested data can be parsed but then crashes _transcript_hash.
    if not all(isinstance(value, str) for value in msg.values()):
        raise ProtocolError(f"every {expected_type} field must be text")
    return msg


def _text_field(msg: dict, field: str) -> str:
    value = msg.get(field)
    if not isinstance(value, str):
        raise ProtocolError(f"{msg['type']} has no valid {field}")
    return value


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _bytes_field(msg: dict, field: str) -> bytes:
    try:
        return base64.b64decode(_text_field(msg, field), validate=True)
    except ValueError as exc:
        raise ProtocolError(f"{msg['type']} has no valid {field}") from exc


def _nonce_field(msg: dict, field: str) -> bytes:
    nonce = _bytes_field(msg, field)
    if len(nonce) != NONCE_BYTES:
        raise ProtocolError(f"{field} must be {NONCE_BYTES} bytes")
    return nonce
