"""Multi-client chat server (Adam, PLAN.md section 4.7)."""

from __future__ import annotations

from scs.auth.sessions import SessionManager
from scs.auth.userstore import UserStore
from scs.keymgmt.keystore import KeyStore


class ChatServer:
    """TCP chat server; one thread per client."""

    def __init__(
        self,
        host: str,
        port: int,
        keystore: KeyStore,
        users: UserStore,
        sessions: SessionManager,
        key_password: str,
    ) -> None:
        """Store dependencies and load the server key."""
        raise NotImplementedError

    def serve_forever(self) -> None:
        """Accept clients until shutdown(), one thread per client."""
        raise NotImplementedError

    def shutdown(self) -> None:
        """Stop accepting and close all client connections."""
        raise NotImplementedError
