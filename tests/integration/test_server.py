"""Chat server tests: connections, chat, bad clients and shutdown (Adam)."""

import errno
import socket
import time

import pytest

from scs.crypto.hashing import sha256_hex
from scs.keymgmt.keystore import KnownHosts
from scs.net import server as server_module
from scs.net.framing import recv_frame, send_frame
from scs.net.protocol import client_handshake
from tests.helpers import flip_byte


@pytest.fixture
def open_socket(running_server):
    """Opens plain TCP connections to the server and closes them after the test."""
    opened = []

    def connect():
        sock = socket.create_connection((running_server.host, running_server.port), timeout=5)
        opened.append(sock)
        return sock

    yield connect
    for sock in opened:
        sock.close()


@pytest.fixture
def connect(running_server, open_socket, tmp_path):
    """Connects to the server, does the handshake and returns the client's channel."""
    known_hosts = KnownHosts(str(tmp_path / "known_hosts.json"))

    def make():
        return client_handshake(
            open_socket(), known_hosts, running_server.host, running_server.port
        )

    return make


class User:
    """A connected user with a valid token. Announces itself with USERS, so it is online."""

    def __init__(self, channel, name, token):
        self.channel, self.name, self.token = channel, name, token
        self.users()

    def request(self, kind, **fields):
        self.channel.send({"type": kind, "token": self.token, **fields})

    def users(self):
        self.request("USERS")
        reply = self.channel.recv()
        assert reply["type"] == "USERS"
        return reply["users"]

    def chat(self, text, to=None):
        self.request("CHAT", to=to, text=text, sha256=sha256_hex(text.encode()))


@pytest.fixture
def join(running_server, connect):
    def make(name):
        return User(connect(), name, running_server.sessions.issue(name))

    return make


def _is_served(channel) -> bool:
    """True if the server still answers on this channel."""
    channel.send({"type": "USERS"})
    return channel.recv()["type"] == "AUTH_FAIL"


def _assert_closed(sock):
    with pytest.raises(ConnectionError):
        recv_frame(sock)


# ------------------------------------------------------------------ normal use


def test_several_clients_are_served_at_once(connect):
    channels = [connect() for _ in range(3)]
    assert all(_is_served(channel) for channel in channels)


def test_silent_connection_does_not_block_others(open_socket, connect):
    open_socket()  # connects and never says anything
    assert _is_served(connect())


# ------------------------------------------------------------------ chat


def test_broadcast_reaches_everyone_except_the_sender(join):
    adam, karim, youssef = join("adam"), join("karim"), join("youssef")
    adam.chat("salam ✓")
    for user in (karim, youssef):
        msg = user.channel.recv()
        assert isinstance(msg.pop("ts"), float)
        assert msg == {
            "type": "BROADCAST",
            "from": "adam",
            "to": None,
            "text": "salam ✓",
            "sha256": sha256_hex("salam ✓".encode()),
        }
    assert adam.users() == ["adam", "karim", "youssef"]  # the next reply is not the broadcast


def test_direct_message_reaches_only_that_user(join):
    adam, karim, youssef = join("adam"), join("karim"), join("youssef")
    adam.chat("secret", to="karim")
    msg = karim.channel.recv()
    assert (msg["from"], msg["to"], msg["text"]) == ("adam", "karim", "secret")
    assert youssef.users() == ["adam", "karim", "youssef"]  # nothing else was waiting


def test_sender_name_comes_from_the_token(join):
    adam, karim = join("adam"), join("karim")
    adam.request("CHAT", text="hi", sha256=sha256_hex(b"hi"), **{"from": "youssef"})
    assert karim.channel.recv()["from"] == "adam"


def test_message_to_someone_offline_is_reported(join):
    adam = join("adam")
    adam.chat("hi", to="nobody")
    reply = adam.channel.recv()
    assert reply["type"] == "ERROR" and "nobody" in reply["reason"]
    assert adam.users() == ["adam"]  # still connected


def test_too_long_message_is_refused(join):
    """Otherwise it could fit in the sender's frame but not in the receivers' frames."""
    adam, karim = join("adam"), join("karim")
    adam.chat("x" * 10_001)
    assert adam.channel.recv()["type"] == "ERROR"
    adam.chat("x" * 10_000)
    assert len(karim.channel.recv()["text"]) == 10_000


def test_user_who_leaves_is_no_longer_online(join):
    adam, karim, youssef = join("adam"), join("karim"), join("youssef")
    karim.request("LOGOUT")
    karim.request("USERS")
    assert karim.channel.recv()["type"] == "AUTH_FAIL"  # the token no longer works
    assert adam.users() == ["adam", "youssef"]

    youssef.channel.close()
    deadline = time.monotonic() + 5
    while adam.users() != ["adam"]:
        assert time.monotonic() < deadline


def test_newer_login_replaces_the_older_one(join):
    old, karim, new = join("adam"), join("karim"), join("adam")
    _assert_closed(old.channel.sock)
    karim.chat("hi", to="adam")
    assert new.channel.recv()["text"] == "hi"


def test_digest_is_not_copied_from_the_sender(join):
    """Padding is ignored by the check, but could make the message too big for the receivers."""
    adam, karim = join("adam"), join("karim")
    adam.request("CHAT", text="hi", sha256=" " * 1000 + sha256_hex(b"hi"))
    assert karim.channel.recv()["sha256"] == sha256_hex(b"hi")


def test_user_whose_login_ended_gets_no_more_messages(running_server, join):
    adam, karim, youssef = join("adam"), join("karim"), join("youssef")
    running_server.sessions.revoke_user("karim")
    adam.chat("to all")
    assert youssef.channel.recv()["text"] == "to all"
    adam.chat("private", to="karim")
    assert adam.channel.recv()["type"] == "ERROR"
    assert adam.users() == ["adam", "youssef"]
    karim.request("USERS")
    assert karim.channel.recv()["type"] == "AUTH_FAIL"  # and no chat message before it


def test_new_login_on_the_same_connection_keeps_the_user_online(running_server, join):
    adam, karim = join("adam"), join("karim")
    old_token, karim.token = karim.token, running_server.sessions.issue("karim")
    karim.users()
    running_server.sessions.revoke(old_token)
    adam.chat("hi", to="karim")
    assert karim.channel.recv()["text"] == "hi"


def test_chat_keeps_working_after_a_rekey(join):
    adam, karim = join("adam"), join("karim")
    adam.channel.rekey()
    adam.chat("new keys")
    assert karim.channel.recv()["text"] == "new keys"
    karim.chat("works")
    assert adam.channel.recv()["text"] == "works"


@pytest.mark.parametrize("like_windows", [False, True])
def test_slow_user_is_dropped_and_does_not_block_the_others(
    join, monkeypatch, caplog, like_windows
):
    monkeypatch.setattr(server_module, "MAX_WAITING_MESSAGES", 3)
    if like_windows:  # on Windows, closing a socket does not wake the thread waiting on it
        monkeypatch.setattr(server_module, "disconnect", lambda sock: None)
    adam, karim, slow = join("adam"), join("karim"), join("slow")  # slow never reads
    # How many messages it takes depends on the system's socket buffers: send until dropped.
    deadline = time.monotonic() + 30
    i = 0
    while time.monotonic() < deadline:
        adam.chat(f"{i:05}" + "x" * 9_000)
        assert karim.channel.recv()["text"].startswith(f"{i:05}")
        if i % 50 == 0 and "slow" not in adam.users():
            if not like_windows:  # the connection was really closed (a timeout is not)
                with pytest.raises(ConnectionError):
                    while True:
                        slow.channel.recv()
            return
        i += 1
    if "too slow" in caplog.text:
        pytest.fail("the server dropped slow but still lists it online")
    pytest.fail("the server never dropped slow")


# ------------------------------------------------------------------ not logged in


@pytest.mark.parametrize("kind", ["CHAT", "USERS", "LOGOUT"])
def test_request_without_a_valid_token_is_refused(connect, kind):
    channel = connect()
    # The connection stays open after each refusal, so the user can still log in.
    for token in ({}, {"token": "made-up"}, {"token": 5}):
        channel.send({"type": kind, "to": "karim", "text": "hi", **token})
        assert channel.recv()["type"] == "AUTH_FAIL"


# ------------------------------------------------------------------ bad clients


@pytest.mark.parametrize("kind", ["NOPE", None, ["CHAT"]])
def test_unknown_message_type_gets_an_error_and_is_closed(connect, kind):
    channel = connect()
    channel.send({"type": kind})
    assert channel.recv()["type"] == "ERROR"
    _assert_closed(channel.sock)


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"text": 5},
        {"text": "hi", "to": ["karim"]},
        {"text": "\ud800"},  # valid JSON, but cannot be encoded as UTF-8
    ],
)
def test_malformed_chat_gets_an_error_and_is_closed(join, fields):
    adam = join("adam")
    adam.request("CHAT", **fields)
    assert adam.channel.recv()["type"] == "ERROR"
    _assert_closed(adam.channel.sock)


@pytest.mark.parametrize("digest", [sha256_hex(b"other"), None])
def test_chat_with_a_wrong_digest_is_not_delivered(join, digest):
    adam, karim = join("adam"), join("karim")
    adam.request("CHAT", text="hi", sha256=digest)
    _assert_closed(adam.channel.sock)
    assert "adam" not in karim.users()


def test_error_about_a_huge_frame_still_reaches_the_client(connect):
    """The error text quotes the bad type, so it must be cut to fit in a frame."""
    channel = connect()
    send_frame(channel.sock, {"type": "x" * 900_000})
    assert channel.recv()["type"] == "ERROR"


def test_tampered_frame_closes_only_that_connection(connect, monkeypatch):
    good, bad = connect(), connect()

    def send_tampered(sock, frame):
        send_frame(sock, {**frame, "ct": flip_byte(frame["ct"])})

    with monkeypatch.context() as m:
        m.setattr("scs.net.secure_channel.send_frame", send_tampered)
        bad.send({"type": "USERS"})
        _assert_closed(bad.sock)
    assert _is_served(good)


def test_garbage_instead_of_a_handshake_closes_only_that_connection(open_socket, connect):
    good = connect()
    bad = open_socket()
    recv_frame(bad)  # HELLO
    bad.sendall(b"GET / HTTP/1.1\r\n\r\n")
    _assert_closed(bad)
    assert _is_served(good)
    assert _is_served(connect())


def test_crash_in_one_client_thread_does_not_stop_the_server(running_server, connect, monkeypatch):
    good, bad = connect(), connect()
    with monkeypatch.context() as m:
        m.setattr(running_server.sessions, "validate", lambda token: 1 / 0)
        bad.send({"type": "USERS"})
        _assert_closed(bad.sock)
    assert _is_served(good)
    assert _is_served(connect())


def test_silent_connection_is_cut_off(open_socket, monkeypatch):
    monkeypatch.setattr(server_module, "HANDSHAKE_TIMEOUT_SECONDS", 0.2)
    sock = open_socket()
    recv_frame(sock)  # HELLO, then the client stays silent
    _assert_closed(sock)


def test_quiet_user_is_not_cut_off_after_the_handshake(connect, monkeypatch):
    monkeypatch.setattr(server_module, "HANDSHAKE_TIMEOUT_SECONDS", 0.5)
    channel = connect()
    channel.sock.settimeout(1)
    with pytest.raises(TimeoutError):  # nothing arrives: no message and no close
        channel.recv()
    assert _is_served(channel)


def test_too_many_connections_are_refused(open_socket, connect, monkeypatch):
    monkeypatch.setattr(server_module, "MAX_CONNECTIONS", 2)
    first, second = connect(), connect()
    _assert_closed(open_socket())
    assert _is_served(first) and _is_served(second)

    first.close()  # makes room for one more
    deadline = time.monotonic() + 5
    while True:
        try:
            assert _is_served(connect())
            return
        except ConnectionError:
            assert time.monotonic() < deadline


def test_server_survives_a_failed_accept(running_server, connect, monkeypatch):
    """For example: too many open files."""
    listener = running_server._listener
    failures = []

    class BrokenOnce:
        def accept(self):
            if not failures:
                failures.append(1)
                raise OSError(errno.EMFILE, "Too many open files")
            return listener.accept()

        def __getattr__(self, name):
            return getattr(listener, name)

    monkeypatch.setattr(running_server, "_listener", BrokenOnce())
    connect()  # may still be accepted by the call that was already waiting
    assert _is_served(connect())
    assert failures


# ------------------------------------------------------------------ shutdown


def test_shutdown_closes_clients_and_stops_listening(running_server, connect):
    channel = connect()
    running_server.shutdown()
    _assert_closed(channel.sock)
    with pytest.raises(ConnectionRefusedError):
        socket.create_connection((running_server.host, running_server.port), timeout=5)
