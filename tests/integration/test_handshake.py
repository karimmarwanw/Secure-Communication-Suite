"""Handshake integration tests (Adam).

Real client and server code over real sockets. The attacks are the active attacks of
Section 1: masquerade (fake server) and modification of messages (man in the middle).
"""

import base64
import socket
from concurrent.futures import ThreadPoolExecutor

import pytest

from scs.crypto.asymmetric import fingerprint, public_key_to_pem, sign
from scs.errors import IntegrityError, ProtocolError
from scs.keymgmt.exchange import create_session_key, wrap_session_key
from scs.keymgmt.keystore import KnownHosts
from scs.net.framing import recv_frame, send_frame
from scs.net.protocol import client_handshake, server_handshake
from tests.helpers import flip_byte

HOST, PORT = "chat.example", 5050


@pytest.fixture
def known_hosts(tmp_path):
    return KnownHosts(str(tmp_path / "known_hosts.json"))


@pytest.fixture
def sockets():
    """Makes connected socket pairs and closes them after the test."""
    opened = []

    def make():
        pair = socket.socketpair()
        for s in pair:
            s.settimeout(5)
        opened.extend(pair)
        return pair

    yield make
    for s in opened:
        s.close()


@pytest.fixture
def pool():
    with ThreadPoolExecutor() as executor:
        yield executor


@pytest.fixture
def mitm(sockets, pool, known_hosts, rsa_key):
    """client <-> attacker <-> server, both running. The attacker talks to the client through
    `tap` and to the server through `inject`; client and server are futures."""
    c, tap = sockets()
    inject, s = sockets()
    server = pool.submit(server_handshake, s, rsa_key)
    client = pool.submit(client_handshake, c, known_hosts, HOST, PORT)
    return tap, inject, client, server


def _connect(sockets, pool, known_hosts, server_key):
    """A full handshake with nobody in the middle. Returns (client, server) channels."""
    c, s = sockets()
    server = pool.submit(server_handshake, s, server_key)
    client = client_handshake(c, known_hosts, HOST, PORT)
    return client, server.result(timeout=5)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _assert_nothing_more_sent(sock):
    sock.setblocking(False)
    with pytest.raises(BlockingIOError):
        sock.recv(1)


# ------------------------------------------------------------------ normal use


def test_channel_works_both_ways_after_handshake(sockets, pool, known_hosts, rsa_key):
    client, server = _connect(sockets, pool, known_hosts, rsa_key)
    client.send({"type": "CHAT", "text": "salam ✓"})
    assert server.recv() == {"type": "CHAT", "text": "salam ✓"}
    server.send({"type": "AUTH_OK"})
    assert client.recv() == {"type": "AUTH_OK"}


def test_each_connection_and_direction_gets_its_own_key(sockets, pool, known_hosts, rsa_key):
    first, _ = _connect(sockets, pool, known_hosts, rsa_key)
    second, _ = _connect(sockets, pool, known_hosts, rsa_key)
    assert len({first.send_key, first.recv_key, second.send_key, second.recv_key}) == 4


def test_new_server_is_remembered(sockets, pool, known_hosts, rsa_key):
    _connect(sockets, pool, known_hosts, rsa_key)
    assert known_hosts.check(HOST, PORT, fingerprint(rsa_key)) == "match"


# ------------------------------------------------------------------ fake server


def test_changed_server_key_aborts_before_sending_anything(
    sockets, pool, known_hosts, rsa_key, other_rsa_key
):
    known_hosts.remember(HOST, PORT, fingerprint(other_rsa_key))
    c, s = sockets()
    server = pool.submit(server_handshake, s, rsa_key)

    with pytest.raises(ProtocolError, match="WARNING") as err:
        client_handshake(c, known_hosts, HOST, PORT)

    assert fingerprint(rsa_key) in str(err.value)  # the user can compare it with the admin
    c.close()
    with pytest.raises(ConnectionError):  # the server saw the close, not a KEY_EXCHANGE
        server.result(timeout=5)
    assert known_hosts.check(HOST, PORT, fingerprint(other_rsa_key)) == "match"


def test_server_that_does_not_own_the_key_is_rejected(
    sockets, pool, known_hosts, rsa_key, other_rsa_key
):
    """The attacker copies the real public key but has to sign with its own private key."""
    c, attacker = sockets()
    client = pool.submit(client_handshake, c, known_hosts, HOST, PORT)
    send_frame(attacker, _hello(rsa_key))
    recv_frame(attacker)
    send_frame(attacker, {"type": "KEY_ACK", "signature": _b64(sign(other_rsa_key, b"x" * 32))})

    with pytest.raises(IntegrityError):
        client.result(timeout=5)
    assert known_hosts.check(HOST, PORT, fingerprint(rsa_key)) == "new"


# ------------------------------------------------------------------ man in the middle


def test_changed_server_nonce_is_rejected(mitm):
    tap, inject, client, server = mitm
    hello = recv_frame(inject)
    send_frame(tap, {**hello, "server_nonce": flip_byte(hello["server_nonce"])})
    send_frame(inject, recv_frame(tap))
    server.result(timeout=5)
    send_frame(tap, recv_frame(inject))

    with pytest.raises(IntegrityError):
        client.result(timeout=5)


def test_changed_client_nonce_is_rejected(mitm):
    tap, inject, client, server = mitm
    send_frame(tap, recv_frame(inject))
    exchange = recv_frame(tap)
    send_frame(inject, {**exchange, "client_nonce": flip_byte(exchange["client_nonce"])})
    server.result(timeout=5)
    send_frame(tap, recv_frame(inject))

    with pytest.raises(IntegrityError):
        client.result(timeout=5)


def test_changed_session_key_is_rejected_by_the_server(sockets, pool, rsa_key):
    c, s = sockets()
    server = pool.submit(server_handshake, s, rsa_key)
    recv_frame(c)
    exchange = _key_exchange(rsa_key)
    send_frame(c, {**exchange, "wrapped_key": flip_byte(exchange["wrapped_key"])})

    with pytest.raises(IntegrityError):
        server.result(timeout=5)
    _assert_nothing_more_sent(c)


# ------------------------------------------------------------------ malformed messages


def _hello(key) -> dict:
    return {
        "type": "HELLO",
        "version": "SCS1",
        "server_pub_pem": public_key_to_pem(key).decode(),
        "server_nonce": _b64(bytes(32)),
    }


def _key_exchange(key) -> dict:
    return {
        "type": "KEY_EXCHANGE",
        "wrapped_key": _b64(wrap_session_key(key.publickey(), create_session_key())),
        "client_nonce": _b64(bytes(32)),
    }


@pytest.mark.parametrize(
    "change",
    [
        {"type": "KEY_ACK"},
        {"extra": ["not text"]},  # nested data could crash the transcript hash
        {"version": "SCS0"},
        {"server_pub_pem": None},
        {"server_pub_pem": "not a key"},
        {"server_pub_pem": "\ud800"},  # valid JSON, but cannot be encoded as UTF-8
        {"server_nonce": None},
        {"server_nonce": "!!!"},
        {"server_nonce": "é"},
        {"server_nonce": _b64(b"short")},
    ],
)
def test_client_rejects_bad_hello(sockets, known_hosts, rsa_key, change):
    c, s = sockets()
    send_frame(s, {**_hello(rsa_key), **change})
    with pytest.raises(ProtocolError):
        client_handshake(c, known_hosts, HOST, PORT)
    _assert_nothing_more_sent(s)


@pytest.mark.parametrize(
    "change",
    [
        {"type": "LOGIN"},
        {"extra": ["not text"]},
        {"wrapped_key": None},
        {"client_nonce": None},
        {"client_nonce": _b64(b"short")},
    ],
)
def test_server_rejects_bad_key_exchange(sockets, rsa_key, change):
    c, s = sockets()
    send_frame(c, {**_key_exchange(rsa_key), **change})
    with pytest.raises(ProtocolError):
        server_handshake(s, rsa_key)


@pytest.mark.parametrize("ack", [{"type": "AUTH_OK"}, {"type": "KEY_ACK"}])
def test_client_rejects_bad_key_ack(sockets, known_hosts, rsa_key, ack):
    c, s = sockets()
    send_frame(s, _hello(rsa_key))
    send_frame(s, ack)
    with pytest.raises(ProtocolError):
        client_handshake(c, known_hosts, HOST, PORT)
