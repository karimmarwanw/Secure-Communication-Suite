"""Message types and handshake logic (Adam, PLAN.md sections 4.7 and 6)."""

from __future__ import annotations

import socket

from Crypto.PublicKey.RSA import RsaKey

from scs.keymgmt.keystore import KnownHosts
from scs.net.secure_channel import SecureChannel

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
REKEY = "REKEY"
LOGOUT = "LOGOUT"
ERROR = "ERROR"


def client_handshake(
    sock: socket.socket, known_hosts: KnownHosts, host: str, port: int
) -> SecureChannel:
    """Run the client side of the handshake and return the secure channel."""
    raise NotImplementedError


def server_handshake(sock: socket.socket, server_private_key: RsaKey) -> SecureChannel:
    """Run the server side of the handshake and return the secure channel."""
    raise NotImplementedError
