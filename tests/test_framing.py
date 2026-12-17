"""Tests for scs/net/framing.py (Adam)."""

import socket
import struct
import threading

import pytest

from scs.config import MAX_FRAME_BYTES
from scs.errors import ProtocolError
from scs.net.framing import finish_and_drain, recv_frame, send_frame
from tests.helpers import DEEP_JSON, HUGE_NUMBER_JSON


@pytest.fixture
def pair():
    """A connected pair of sockets, closed after the test."""
    a, b = socket.socketpair()
    a.settimeout(5)
    b.settimeout(5)
    yield a, b
    a.close()
    b.close()


def _in_thread(fn, *args):
    """Run fn in a thread: big sends block until the other side reads."""
    t = threading.Thread(target=fn, args=args)
    t.start()
    return t


def _roundtrip(pair, obj):
    a, b = pair
    t = _in_thread(send_frame, a, obj)
    got = recv_frame(b)
    t.join()
    return got


def _text_of_frame_size(size: int) -> dict:
    """A dict whose compact JSON encoding is exactly size bytes."""
    overhead = len('{"t":""}')
    return {"t": "x" * (size - overhead)}


def test_roundtrip_empty_object(pair):
    assert _roundtrip(pair, {}) == {}


def test_roundtrip_1kb(pair):
    obj = _text_of_frame_size(1024)
    assert _roundtrip(pair, obj) == obj


def test_roundtrip_max_size_1mb(pair):
    obj = _text_of_frame_size(MAX_FRAME_BYTES)
    assert _roundtrip(pair, obj) == obj


def test_roundtrip_unicode(pair):
    obj = {"text": "مرحبا 👋", "n": 3, "nested": {"ok": True}}
    assert _roundtrip(pair, obj) == obj


def test_send_oversized_raises_and_sends_nothing(pair):
    a, b = pair
    with pytest.raises(ProtocolError):
        send_frame(a, _text_of_frame_size(MAX_FRAME_BYTES + 1))
    b.setblocking(False)
    with pytest.raises(BlockingIOError):
        b.recv(1)


def test_recv_oversized_header_rejected(pair):
    a, b = pair
    a.sendall(struct.pack(">I", MAX_FRAME_BYTES + 1))
    with pytest.raises(ProtocolError):
        recv_frame(b)


def test_zero_length_frame_rejected(pair):
    a, b = pair
    a.sendall(struct.pack(">I", 0))
    with pytest.raises(ProtocolError):
        recv_frame(b)


@pytest.mark.parametrize("body", [b"not json", b"\xff\xfe\x00", b"[1, 2, 3]", b'"just a string"'])
def test_bad_body_rejected(pair, body):
    a, b = pair
    a.sendall(struct.pack(">I", len(body)) + body)
    with pytest.raises(ProtocolError):
        recv_frame(b)


@pytest.mark.parametrize("body", [HUGE_NUMBER_JSON, DEEP_JSON], ids=["huge number", "deep"])
def test_json_that_breaks_the_parser_is_rejected(pair, body):
    a, b = pair
    t = _in_thread(a.sendall, struct.pack(">I", len(body)) + body)
    with pytest.raises(ProtocolError):
        recv_frame(b)
    t.join()


def test_partial_reads_one_byte_at_a_time(pair):
    a, b = pair
    body = b'{"type":"HELLO","n":42}'
    data = struct.pack(">I", len(body)) + body

    def trickle():
        for i in range(len(data)):
            a.sendall(data[i : i + 1])

    t = _in_thread(trickle)
    assert recv_frame(b) == {"type": "HELLO", "n": 42}
    t.join()


def test_back_to_back_frames_not_mixed(pair):
    a, b = pair
    send_frame(a, {"n": 1})
    send_frame(a, {"n": 2})
    assert recv_frame(b) == {"n": 1}
    assert recv_frame(b) == {"n": 2}


def test_peer_closed_before_header(pair):
    a, b = pair
    a.close()
    with pytest.raises(ConnectionError):
        recv_frame(b)


def test_peer_closed_mid_frame(pair):
    a, b = pair
    a.sendall(struct.pack(">I", 100) + b'{"half":')
    a.close()
    with pytest.raises(ConnectionError):
        recv_frame(b)


def test_last_reply_arrives_although_the_peer_sent_more(pair):
    """The server answers a bad frame with an ERROR and hangs up, while the client's next
    frame is still unread. Closing a socket with unread data resets the connection, and on
    Windows the client then loses the ERROR. finish_and_drain reads the rest first."""
    server, client = pair
    send_frame(client, {"type": "CHAT", "seq": 2})
    send_frame(client, {"type": "CHAT", "seq": 1})  # still unread when the server hangs up
    recv_frame(server)
    send_frame(server, {"type": "ERROR", "reason": "bad seq"})
    finish_and_drain(server, seconds=0.2)
    server.close()
    assert recv_frame(client) == {"type": "ERROR", "reason": "bad seq"}
    with pytest.raises(ConnectionError, match="peer closed"):  # a clean end, not a reset
        recv_frame(client)
