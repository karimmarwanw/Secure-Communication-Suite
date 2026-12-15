"""Chat client (Adam, PLAN.md section 4.7)."""

from __future__ import annotations

import base64
import binascii
import socket
from collections.abc import Callable

from Crypto.PublicKey.RSA import RsaKey

from scs.auth.cert_auth import sign_challenge
from scs.crypto.asymmetric import public_key_to_pem
from scs.crypto.hashing import sha256_hex, verify_sha256
from scs.errors import (
    AuthenticationError,
    IntegrityError,
    ProtocolError,
    RegistrationError,
    SCSError,
)
from scs.keymgmt.keystore import KnownHosts
from scs.net.protocol import (
    AUTH_FAIL,
    AUTH_OK,
    BROADCAST,
    CERT_CHALLENGE,
    CERT_LOGIN,
    CERT_LOGIN_START,
    CHAT,
    LOGIN,
    LOGOUT,
    REGISTER,
    USERS,
    client_handshake,
)
from scs.net.secure_channel import SecureChannel

TIMEOUT_SECONDS = 10  # for connecting and for the answer to register and login


class ChatClient:
    """Client side of the chat protocol.

    Order of use: connect(), register() / login(), then receive_loop() in its own thread.
    register() and login() read the server's answer themselves, so do not call them while
    receive_loop() is running. Everything else can be called at any time after login."""

    def __init__(self, host: str, port: int, *, known_hosts: KnownHosts | None = None) -> None:
        """Remember the server address. known_hosts defaults to data/known_hosts.json."""
        self._host = host
        self._port = port
        self._known_hosts = known_hosts if known_hosts is not None else KnownHosts()
        self._channel: SecureChannel | None = None
        self._token: str | None = None

    def connect(self) -> None:
        """Open the socket and run client_handshake."""
        sock = socket.create_connection((self._host, self._port), timeout=TIMEOUT_SECONDS)
        try:
            self._channel = client_handshake(sock, self._known_hosts, self._host, self._port)
        except BaseException:
            sock.close()
            raise

    def register(self, username: str, password: str, public_key: RsaKey | None = None) -> None:
        """Register a new account. Give public_key to allow login_with_certificate later.
        RegistrationError if the server refuses."""
        msg = {"type": REGISTER, "username": username, "password": password}
        if public_key is not None:
            msg["pub_pem"] = public_key_to_pem(public_key).decode("ascii")
        self._ask(msg, AUTH_OK, RegistrationError)

    def login(self, username: str, password: str) -> str:
        """Log in with a password; returns the session token.
        AuthenticationError if the server refuses."""
        msg = {"type": LOGIN, "username": username, "password": password}
        return self._keep_token(self._ask(msg, AUTH_OK, AuthenticationError))

    def login_with_certificate(self, username: str, private_key: RsaKey) -> str:
        """Log in with RSA challenge-response; returns the session token.
        The private key never leaves this client. AuthenticationError if the server refuses."""
        msg = {"type": CERT_LOGIN_START, "username": username}
        challenge_b64 = self._ask(msg, CERT_CHALLENGE, AuthenticationError).get("challenge")
        try:
            challenge = base64.b64decode(challenge_b64, validate=True)
            signature = sign_challenge(private_key, challenge, username)
        except (TypeError, ValueError, binascii.Error) as exc:
            raise ProtocolError("the server sent an invalid challenge") from exc
        msg = {
            "type": CERT_LOGIN,
            "username": username,
            "challenge": challenge_b64,
            "signature": base64.b64encode(signature).decode("ascii"),
        }
        return self._keep_token(self._ask(msg, AUTH_OK, AuthenticationError))

    def send_chat(self, text: str, to: str | None = None) -> None:
        """Send a message to one user, or broadcast when to is None."""
        digest = sha256_hex(text.encode("utf-8"))
        self._send_request(CHAT, to=to, text=text, sha256=digest)

    def request_users(self) -> None:
        """Ask who is online. The USERS answer goes to the on_message of receive_loop."""
        self._send_request(USERS)

    def rekey(self) -> None:
        """Change the encryption keys of both directions."""
        self._connected().rekey()

    def receive_loop(self, on_message: Callable[[dict], None]) -> None:
        """Receive messages and pass each one to on_message until closed.

        on_message gets BROADCAST, USERS, ERROR and AUTH_FAIL messages. IntegrityError or
        ProtocolError if a message was altered or malformed; the connection is then closed."""
        channel = self._connected()
        channel.sock.settimeout(None)  # the others may stay quiet for a long time
        while True:
            try:
                msg = channel.recv()
                if msg.get("type") == BROADCAST:
                    _check_digest(msg)
            except OSError:
                return  # one side closed the connection
            except SCSError:
                channel.close()
                raise
            on_message(msg)

    def close(self) -> None:
        """Log out and close the connection."""
        if self._channel is None:
            return
        try:
            if self._token is not None:
                self._send_request(LOGOUT)
        except OSError:
            pass  # the server already left
        self._channel.close()
        self._channel = None
        self._token = None

    def _connected(self) -> SecureChannel:
        if self._channel is None:
            raise ConnectionError("not connected")
        return self._channel

    def _send_request(self, kind: str, **fields: str | None) -> None:
        self._connected().send({"type": kind, "token": self._token, **fields})

    def _ask(self, msg: dict, expected_type: str, error: type[SCSError]) -> dict:
        """Send msg and return the answer. error(reason) if the server says AUTH_FAIL."""
        channel = self._connected()
        channel.send(msg)
        reply = channel.recv()
        if reply.get("type") == AUTH_FAIL:
            raise error(str(reply.get("reason")))
        if reply.get("type") != expected_type:
            raise ProtocolError(f"unexpected answer to {msg['type']}")
        return reply

    def _keep_token(self, reply: dict) -> str:
        token = reply.get("token")
        if not isinstance(token, str):
            raise ProtocolError("the server sent no session token")
        self._token = token
        return token


def _check_digest(msg: dict) -> None:
    text = msg.get("text")
    if not isinstance(text, str):
        raise ProtocolError("malformed BROADCAST message")
    if not verify_sha256(text.encode("utf-8", "surrogatepass"), msg.get("sha256")):
        raise IntegrityError("message rejected: integrity check failed")
