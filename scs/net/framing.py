"""Length-prefixed JSON frames over TCP (Adam, PLAN.md section 4.7)."""

from __future__ import annotations

import json
import socket
import struct

from scs.config import MAX_FRAME_BYTES
from scs.errors import ProtocolError

_HEADER = struct.Struct(">I")  # 4-byte big-endian unsigned length


def send_frame(sock: socket.socket, obj: dict) -> None:
    """4-byte big-endian length + UTF-8 JSON. Binary values must already be base64 strings."""
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_FRAME_BYTES:
        raise ProtocolError(f"frame too large: {len(body)} > {MAX_FRAME_BYTES} bytes")
    sock.sendall(_HEADER.pack(len(body)) + body)


def recv_frame(sock: socket.socket) -> dict:
    """Reads exactly one frame. ProtocolError if > MAX_FRAME_BYTES or not valid JSON.
    ConnectionError if the peer closed."""
    (length,) = _HEADER.unpack(_recv_exact(sock, _HEADER.size))
    # Check the length before reading the body, so a peer cannot make us allocate huge buffers.
    if length > MAX_FRAME_BYTES:
        raise ProtocolError(f"frame too large: {length} > {MAX_FRAME_BYTES} bytes")
    body = _recv_exact(sock, length)
    try:
        obj = json.loads(body.decode("utf-8"))
    except (ValueError, RecursionError) as exc:  # huge numbers, deep nesting
        raise ProtocolError("frame is not valid UTF-8 JSON") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("frame must be a JSON object")
    return obj


def disconnect(sock: socket.socket) -> None:
    """End the connection. This also wakes up a thread that is waiting on sock, which
    sock.close() alone does not do."""
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass  # already disconnected


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes; TCP may deliver them in several pieces."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed the connection")
        buf += chunk
    return bytes(buf)
