"""Length-prefixed JSON frames over TCP (Adam, PLAN.md section 4.7)."""

from __future__ import annotations

import socket


def send_frame(sock: socket.socket, obj: dict) -> None:
    """4-byte big-endian length + UTF-8 JSON. Binary values must already be base64 strings."""
    raise NotImplementedError


def recv_frame(sock: socket.socket) -> dict:
    """Reads exactly one frame. ProtocolError if > MAX_FRAME_BYTES or not valid JSON.
    ConnectionError if the peer closed."""
    raise NotImplementedError
