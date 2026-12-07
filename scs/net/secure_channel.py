"""AES-GCM channel with sequence numbers (Adam, PLAN.md section 4.7)."""

from __future__ import annotations

import socket


class SecureChannel:
    """Wraps a socket after the handshake. Every frame:
    {"type":"ENC","seq":n,"nonce":..,"ct":..,"tag":..}
    AAD = b"SCS1|" + direction + b"|" + str(seq). Receiver requires seq == last_seq + 1
    (rejects replays, drops, and reordering with ProtocolError)."""

    def __init__(
        self, sock: socket.socket, send_key: bytes, recv_key: bytes, is_server: bool
    ) -> None:
        """Wrap sock with per-direction keys."""
        raise NotImplementedError

    def send(self, msg: dict) -> None:
        """JSON-encode msg and send it encrypted with symmetric.encrypt."""
        raise NotImplementedError

    def recv(self) -> dict:
        """Receive one message. IntegrityError / ProtocolError on any problem."""
        raise NotImplementedError

    def close(self) -> None:
        """Close the underlying socket."""
        raise NotImplementedError
