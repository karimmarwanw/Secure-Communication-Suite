"""Chat client (Adam, PLAN.md section 4.7)."""

from __future__ import annotations

from collections.abc import Callable

from Crypto.PublicKey.RSA import RsaKey


class ChatClient:
    """Client side of the chat protocol."""

    def __init__(self, host: str, port: int) -> None:
        """Remember the server address."""
        raise NotImplementedError

    def connect(self) -> None:
        """Open the socket and run client_handshake."""
        raise NotImplementedError

    def register(self, username: str, password: str) -> None:
        """Register a new account."""
        raise NotImplementedError

    def login(self, username: str, password: str) -> str:
        """Log in with a password; returns the session token."""
        raise NotImplementedError

    def login_with_certificate(self, username: str, private_key: RsaKey) -> str:
        """Log in with RSA challenge-response; returns the session token."""
        raise NotImplementedError

    def send_chat(self, text: str, to: str | None = None) -> None:
        """Send a message to one user, or broadcast when to is None."""
        raise NotImplementedError

    def receive_loop(self, on_message: Callable[[dict], None]) -> None:
        """Receive messages and pass each one to on_message until closed."""
        raise NotImplementedError

    def close(self) -> None:
        """Log out and close the connection."""
        raise NotImplementedError
