"""Tests for scs/net/client.py (Adam).

The test plays the server: it does the real handshake, then checks exactly what the client
sends and chooses the answers, including answers that the real server never gives.
"""

import socket
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from scs.crypto.asymmetric import fingerprint
from scs.crypto.hashing import sha256_hex
from scs.errors import AuthenticationError, IntegrityError, ProtocolError, RegistrationError
from scs.keymgmt.keystore import KnownHosts
from scs.net.client import ChatClient
from scs.net.protocol import server_handshake


@pytest.fixture
def pool():
    with ThreadPoolExecutor() as executor:
        yield executor


@pytest.fixture
def listener():
    with socket.create_server(("127.0.0.1", 0)) as sock:
        sock.settimeout(5)
        yield sock


@pytest.fixture
def known_hosts(tmp_path):
    return KnownHosts(str(tmp_path / "known_hosts.json"))


@pytest.fixture
def pair(listener, known_hosts, pool, rsa_key):
    """A connected ChatClient and the server's end of its channel."""

    def accept():
        sock, _ = listener.accept()
        sock.settimeout(5)
        return server_handshake(sock, rsa_key)

    accepted = pool.submit(accept)
    client = ChatClient(*listener.getsockname(), known_hosts=known_hosts)
    client.connect()
    server = accepted.result(timeout=5)
    yield client, server
    client.close()
    server.close()


@pytest.fixture
def logged_in(pair, pool):
    client, server = pair
    login = pool.submit(client.login, "adam", "Passw0rd!")
    server.recv()
    server.send({"type": "AUTH_OK", "token": "tok"})
    assert login.result(timeout=5) == "tok"
    return client, server


def _broadcast(text, digest=None):
    digest = digest or sha256_hex(text.encode())
    return {"type": "BROADCAST", "from": "karim", "to": None, "text": text, "sha256": digest}


# ------------------------------------------------------------------ connect


def test_changed_server_key_stops_connect(listener, known_hosts, pool, rsa_key, other_rsa_key):
    host, port = listener.getsockname()
    known_hosts.remember(host, port, fingerprint(other_rsa_key))

    def accept():
        sock, _ = listener.accept()
        with sock, pytest.raises(ConnectionError):  # the client hangs up
            sock.settimeout(5)
            server_handshake(sock, rsa_key)

    accepted = pool.submit(accept)
    with pytest.raises(ProtocolError, match="WARNING"):
        ChatClient(host, port, known_hosts=known_hosts).connect()
    accepted.result(timeout=5)


def test_using_the_client_before_connect_is_an_error(known_hosts):
    client = ChatClient("127.0.0.1", 1, known_hosts=known_hosts)
    with pytest.raises(ConnectionError):
        client.send_chat("hi")
    client.close()  # nothing to close, no error


# ------------------------------------------------------------------ register and login


def test_register(pair, pool):
    client, server = pair
    done = pool.submit(client.register, "adam", "Passw0rd!")
    assert server.recv() == {"type": "REGISTER", "username": "adam", "password": "Passw0rd!"}
    server.send({"type": "AUTH_OK"})
    assert done.result(timeout=5) is None


def test_login_returns_the_token(pair, pool):
    client, server = pair
    done = pool.submit(client.login, "adam", "Passw0rd!")
    assert server.recv() == {"type": "LOGIN", "username": "adam", "password": "Passw0rd!"}
    server.send({"type": "AUTH_OK", "token": "tok"})
    assert done.result(timeout=5) == "tok"


@pytest.mark.parametrize(
    ("method", "error"), [("register", RegistrationError), ("login", AuthenticationError)]
)
def test_refusal_raises_with_the_reason_and_the_user_can_retry(pair, pool, method, error):
    client, server = pair
    done = pool.submit(getattr(client, method), "adam", "bad")
    server.recv()
    server.send({"type": "AUTH_FAIL", "reason": "try again"})
    with pytest.raises(error, match="try again"):
        done.result(timeout=5)

    done = pool.submit(getattr(client, method), "adam", "Passw0rd!")
    assert server.recv()["password"] == "Passw0rd!"
    server.send({"type": "AUTH_OK", "token": "tok"})
    done.result(timeout=5)


@pytest.mark.parametrize("reply", [{"type": "USERS"}, {"type": "AUTH_OK"}])
def test_unexpected_login_reply_is_an_error(pair, pool, reply):
    """AUTH_OK without a token is not a login."""
    client, server = pair
    done = pool.submit(client.login, "adam", "Passw0rd!")
    server.recv()
    server.send(reply)
    with pytest.raises(ProtocolError):
        done.result(timeout=5)


# ------------------------------------------------------------------ chat


@pytest.mark.parametrize("to", [None, "karim"])
def test_send_chat(logged_in, to):
    client, server = logged_in
    client.send_chat("salam ✓", to)
    assert server.recv() == {
        "type": "CHAT",
        "token": "tok",
        "to": to,
        "text": "salam ✓",
        "sha256": sha256_hex("salam ✓".encode()),
    }


def test_request_users(logged_in):
    client, server = logged_in
    client.request_users()
    assert server.recv() == {"type": "USERS", "token": "tok"}


def test_rekey(logged_in):
    client, server = logged_in
    before = server.recv_key
    client.rekey()
    client.send_chat("hi")
    assert server.recv()["text"] == "hi"
    assert server.recv_key != before


def test_receive_loop_passes_messages_on_until_the_server_leaves(logged_in):
    client, server = logged_in
    sent = [_broadcast("salam ✓"), {"type": "USERS", "users": ["adam"]}, {"type": "ERROR"}]
    for msg in sent:
        server.send(msg)
    server.close()
    got = []
    client.receive_loop(got.append)
    assert got == sent


def test_receive_loop_rejects_a_wrong_digest(logged_in):
    client, server = logged_in
    server.send(_broadcast("hi", digest=sha256_hex(b"other")))
    got = []
    with pytest.raises(IntegrityError):
        client.receive_loop(got.append)
    assert got == []
    with pytest.raises(ConnectionError):  # the client closed the connection
        server.recv()


def test_error_in_on_message_is_not_hidden(logged_in):
    client, server = logged_in
    server.send(_broadcast("hi"))

    def full_disk(msg):
        raise OSError("disk full")

    with pytest.raises(OSError, match="disk full"):
        client.receive_loop(full_disk)


def test_receive_loop_waits_for_a_quiet_server(pair, pool, monkeypatch):
    client, server = pair
    client._channel.sock.settimeout(0.2)  # as if the connect timeout were this short
    got = threading.Event()
    loop = pool.submit(client.receive_loop, lambda msg: got.set())
    assert not got.wait(0.5)
    server.send(_broadcast("late"))
    assert got.wait(5)
    client.close()
    loop.result(timeout=5)


def test_close_logs_out_and_ends_the_receive_loop(logged_in, pool):
    client, server = logged_in
    loop = pool.submit(client.receive_loop, lambda msg: None)
    client.close()
    assert server.recv() == {"type": "LOGOUT", "token": "tok"}
    with pytest.raises(ConnectionError):
        server.recv()
    loop.result(timeout=5)
    client.close()  # closing twice is harmless


# ------------------------------------------------------------------ certificate login


def test_register_with_a_public_key_sends_it(pair, pool, rsa_key):
    client, server = pair
    done = pool.submit(client.register, "adam", "Passw0rd!", rsa_key.publickey())
    assert server.recv()["pub_pem"].startswith("-----BEGIN PUBLIC KEY-----")
    server.send({"type": "AUTH_OK"})
    done.result(timeout=5)


@pytest.mark.parametrize("challenge", [None, "!!!", "c2hvcnQ="])  # missing, not base64, too short
def test_invalid_challenge_is_an_error(pair, pool, rsa_key, challenge):
    client, server = pair
    done = pool.submit(client.login_with_certificate, "adam", rsa_key)
    server.recv()
    server.send({"type": "CERT_CHALLENGE", "challenge": challenge})
    with pytest.raises(ProtocolError):
        done.result(timeout=5)
