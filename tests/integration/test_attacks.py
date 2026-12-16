"""Attack tests (PLAN.md section 9). Each owner adds the attacks on their module.

1. test_tampered_frame_rejected (Mohammed)
2. test_replayed_frame_rejected (Mohammed)
3. test_reordered_frames_rejected (Mohammed)
4. test_chat_before_login_rejected (Karim)
5. test_wrong_password_and_lockout_over_network (Karim)
6. test_server_key_change_detected (Youssef)
7. test_mitm_key_swap_detected (Youssef)
8. test_expired_token_rejected (Karim)
9. test_password_not_in_traffic (Youssef)
10. test_chatlog_tamper_detected (Mohammed)

Everything runs over real TCP: the real ChatServer, the real ChatClient, and in between a
`Wire` that the attacker controls. It reads every byte and can send the client to another
machine, like a spoofed DNS answer or a hijacked Wi-Fi router.
"""

import base64
import binascii
import json
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from Crypto.Random import get_random_bytes

from scs.auth import sessions as sessions_module
from scs.auth import userstore as userstore_module
from scs.auth.sessions import SessionManager
from scs.auth.userstore import UserStore
from scs.config import LOCKOUT_SECONDS, MAX_FAILED_LOGINS, SESSION_TOKEN_TTL_SECONDS
from scs.crypto.asymmetric import fingerprint, sign
from scs.crypto.hashing import sha256, sha256_hex
from scs.errors import AuthenticationError, IntegrityError, ProtocolError
from scs.keymgmt.exchange import unwrap_session_key
from scs.keymgmt.keystore import KeyStore, KnownHosts
from scs.net.chatlog import EncryptedChatLog
from scs.net.client import ChatClient
from scs.net.framing import recv_frame, send_frame
from scs.net.protocol import CHAT, NONCE_BYTES, USERS, VERSION
from scs.net.server import ChatServer
from tests.helpers import flip_byte

SERVER_PASSWORD = "server-password-1"  # the KeyStore password, as in conftest.running_server
PASSWORD = "Kalb-El-Asad-2026"
WRONG_PASSWORD = "Wrong-Guess-9999"


# ------------------------------------------------------------------ the attacker's tools


class Wire:
    """The network between the client and the server, in the attacker's hands.

    Each connection to the wire is passed on to `target`, and every byte is recorded in
    `taps` (one entry per connection). The attacker can change `target` at any time."""

    def __init__(self, target):
        self.target = target
        self.taps = []
        self._sockets = []
        self._pumps = []
        self._stopping = threading.Event()
        self._listener = socket.create_server(("127.0.0.1", 0))
        self._listener.settimeout(0.2)  # so close() is noticed, also on Linux
        self.host, self.port = self._listener.getsockname()[:2]
        self._accepter = threading.Thread(target=self._accept, daemon=True)
        self._accepter.start()

    def wait(self):
        """Wait until every connection so far has ended, so the record is complete."""
        for pump in list(self._pumps):
            pump.join(timeout=5)
            assert not pump.is_alive(), "a connection through the wire did not end"

    def close(self):
        self._stopping.set()
        self._accepter.join(timeout=5)
        self._listener.close()
        for s in self._sockets:
            s.close()

    def _accept(self):
        while not self._stopping.is_set():
            try:
                client, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            server = socket.create_connection(self.target, timeout=5)
            server.settimeout(None)
            tap = {"to_server": bytearray(), "to_client": bytearray()}
            self.taps.append(tap)
            self._sockets += [client, server]
            for src, dst, record in (
                (client, server, tap["to_server"]),
                (server, client, tap["to_client"]),
            ):
                pump = threading.Thread(target=_pump, args=(src, dst, record), daemon=True)
                self._pumps.append(pump)
                pump.start()


def _pump(src, dst, record):
    """Copy bytes from src to dst and keep a copy. When one side closes, close both."""
    try:
        while data := src.recv(65536):
            record.extend(data)
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def _fake_server(listener, real_public_pem, signing_key):
    """A fake server that shows the REAL server's public key (anyone can copy it) but
    holds only `signing_key`. Returns what it managed to do."""
    sock, _ = listener.accept()
    with sock:
        sock.settimeout(5)
        hello = {
            "type": "HELLO",
            "version": VERSION,
            "server_pub_pem": real_public_pem,
            "server_nonce": _b64(get_random_bytes(NONCE_BYTES)),
        }
        send_frame(sock, hello)
        key_exchange = recv_frame(sock)
        try:
            unwrap_session_key(signing_key, base64.b64decode(key_exchange["wrapped_key"]))
            opened_session_key = True
        except IntegrityError:
            opened_session_key = False
        # The best it can do: sign exactly the right bytes, but with the key it has.
        signature = sign(signing_key, _transcript(hello, key_exchange))
        send_frame(sock, {"type": "KEY_ACK", "signature": _b64(signature)})
        try:
            after_key_ack = sock.recv(65536)  # b"" once the client hangs up
        except ConnectionResetError:
            after_key_ack = b""
    return {"opened_session_key": opened_session_key, "after_key_ack": after_key_ack}


def _transcript(hello, key_exchange):
    """The bytes a real server signs in KEY_ACK (same rule as protocol._transcript_hash)."""
    return sha256(
        b"".join(
            json.dumps(msg, sort_keys=True, separators=(",", ":")).encode("utf-8")
            for msg in (hello, key_exchange)
        )
    )


def _fetch_public_key(server):
    """Anyone can connect to the real server and copy its public key from HELLO."""
    with socket.create_connection((server.host, server.port), timeout=5) as sock:
        return recv_frame(sock)["server_pub_pem"]


def _what_a_spy_can_read(tap):
    """Everything an eavesdropper can get from the bytes without a key: the raw stream, every
    text field of every frame, and every field that is base64 decoded back to bytes."""
    readable = [bytes(tap["to_server"]), bytes(tap["to_client"])]
    for stream in readable[:2]:
        for frame in _frames(stream):
            for value in _text_values(frame):
                readable.append(value.encode("utf-8"))
                try:
                    readable.append(base64.b64decode(value, validate=True))
                except (binascii.Error, ValueError):
                    pass
    return readable


def _frames(stream):
    """Split a recorded byte stream into its frames (4-byte length + JSON)."""
    frames, i = [], 0
    while i < len(stream):
        (length,) = struct.unpack(">I", stream[i : i + 4])
        frames.append(json.loads(stream[i + 4 : i + 4 + length]))
        i += 4 + length
    return frames


def _text_values(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for value in obj.values():
            yield from _text_values(value)
    elif isinstance(obj, list):
        for value in obj:
            yield from _text_values(value)


def _b64(data):
    return base64.b64encode(data).decode("ascii")


class _Clock:
    """Stands in for the `time` module of one server module, so a test can jump ahead
    (past a lockout or a token's lifetime) without waiting. Only that module is fooled."""

    def __init__(self):
        self.offset = 0.0

    def time(self):
        return time.time() + self.offset

    def advance(self, seconds):
        self.offset += seconds


_NO_TOKEN = object()  # leave the "token" field out of the message completely


def _send_raw(client, kind, token, **fields):
    """Send a request with any token the attacker likes, through the client's real
    encrypted channel (a normal ChatClient only ever sends the token it was given)."""
    msg = {"type": kind, **fields}
    if token is not _NO_TOKEN:
        msg["token"] = token
    client._connected().send(msg)


def _next(client):
    """The next message the server sends to this client (waits at most 10 seconds)."""
    return client._connected().recv()


def _chat_fields(text, to=None):
    return {"to": to, "text": text, "sha256": sha256_hex(text.encode("utf-8"))}


# ------------------------------------------------------------------ fixtures


@pytest.fixture
def known_hosts(tmp_path):
    """The client's address book of server fingerprints (never data/known_hosts.json)."""
    return KnownHosts(str(tmp_path / "known_hosts.json"))


@pytest.fixture
def wire(running_server):
    """client <-> wire <-> running_server, until the attacker changes wire.target."""
    w = Wire((running_server.host, running_server.port))
    yield w
    w.close()


@pytest.fixture
def start_server(tmp_path):
    """Starts more real ChatServers (with their own keys) and stops them after the test."""
    started = []

    def start(keystore):
        users = UserStore(str(tmp_path / f"users-{len(started)}.json"), iterations=1000)
        server = ChatServer("127.0.0.1", 0, keystore, users, SessionManager(), SERVER_PASSWORD)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        started.append((server, thread))
        return server

    yield start
    for server, thread in started:
        server.shutdown()
        thread.join(timeout=5)


@pytest.fixture
def pool():
    with ThreadPoolExecutor() as executor:
        yield executor


@pytest.fixture
def new_client(running_server, known_hosts):
    """Makes ChatClients connected straight to running_server and closes them after."""
    clients = []

    def make():
        client = ChatClient(running_server.host, running_server.port, known_hosts=known_hosts)
        client.connect()
        clients.append(client)
        return client

    yield make
    for client in clients:
        client.close()


def _visit(wire, known_hosts):
    """One normal visit: connect, finish the handshake, leave."""
    client = ChatClient(wire.host, wire.port, known_hosts=known_hosts)
    client.connect()
    client.close()


# ------------------------------------------------------------------ 6. server key change


@pytest.mark.parametrize("who_answers", ["impostor", "rotated"])
def test_server_key_change_detected(
    who_answers, wire, known_hosts, start_server, tmp_path, rsa_key, other_rsa_key
):
    """The client met the real server once. Later a server with another key answers at the
    same address: an impostor, or the real server after a key rotation. Either way the
    client must stop and warn, before it sends anything."""
    _visit(wire, known_hosts)
    assert known_hosts.check(wire.host, wire.port, fingerprint(rsa_key)) == "match"

    keystore = KeyStore(str(tmp_path / f"{who_answers}_keys"))
    if who_answers == "impostor":
        keystore.save_keypair("server", other_rsa_key, SERVER_PASSWORD)
    else:  # the admin rotates the real server's key and restarts it
        keystore.save_keypair("server", rsa_key, SERVER_PASSWORD)
        keystore.rotate_keypair("server", SERVER_PASSWORD)
    new_server = start_server(keystore)
    new_fp = fingerprint(keystore.load_public_key("server"))
    assert new_fp != fingerprint(rsa_key)
    wire.target = (new_server.host, new_server.port)

    client = ChatClient(wire.host, wire.port, known_hosts=known_hosts)
    with pytest.raises(ProtocolError, match="HAS CHANGED") as warning:
        client.connect()

    assert new_fp in str(warning.value)  # the user can compare it with the admin's
    wire.wait()
    assert wire.taps[-1]["to_server"] == b""  # not even the session key was sent
    assert known_hosts.check(wire.host, wire.port, fingerprint(rsa_key)) == "match"


# ------------------------------------------------------------------ 7. MITM key swap


@pytest.mark.parametrize("first_visit", [True, False], ids=["first-visit", "known-server"])
def test_mitm_key_swap_detected(
    first_visit, running_server, wire, known_hosts, pool, rsa_key, other_rsa_key
):
    """A fake server copies the real public key, so the fingerprint looks right, but it
    has to sign KEY_ACK with its own key. The client must refuse it, whether it has seen
    the real server before or not, and must not remember the fake one."""
    real_pem = _fetch_public_key(running_server)
    if not first_visit:
        _visit(wire, known_hosts)

    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(5)
    with listener:
        fake = pool.submit(_fake_server, listener, real_pem, other_rsa_key)
        wire.target = listener.getsockname()[:2]

        client = ChatClient(wire.host, wire.port, known_hosts=known_hosts)
        with pytest.raises(IntegrityError, match="could not prove"):
            client.connect()
        report = fake.result(timeout=5)

    assert report["opened_session_key"] is False  # locked with the real key: useless to it
    assert report["after_key_ack"] == b""  # the client hung up: no login, no password
    expected = "new" if first_visit else "match"
    assert known_hosts.check(wire.host, wire.port, fingerprint(rsa_key)) == expected


def test_only_the_real_private_key_passes_key_ack(running_server, wire, known_hosts, pool, rsa_key):
    """Control for test 7: the same fake server holding the real private key (a stolen
    key file) is accepted. So the private key is the only thing that makes a server real,
    which is why the KeyStore keeps it locked with a password."""
    real_pem = _fetch_public_key(running_server)
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(5)
    with listener:
        fake = pool.submit(_fake_server, listener, real_pem, rsa_key)
        wire.target = listener.getsockname()[:2]

        client = ChatClient(wire.host, wire.port, known_hosts=known_hosts)
        client.connect()
        client.close()
        report = fake.result(timeout=5)

    assert report["opened_session_key"] is True


# ------------------------------------------------------------------ 9. password on the wire


def test_password_not_in_traffic(wire, known_hosts):
    """A spy records everything between client and server while a user registers, types a
    wrong password, then logs in. Neither password nor the session token may show up,
    not even after decoding every base64 field."""
    client = ChatClient(wire.host, wire.port, known_hosts=known_hosts)
    client.connect()
    client.register("sara", PASSWORD)
    with pytest.raises(AuthenticationError):
        client.login("sara", WRONG_PASSWORD)
    token = client.login("sara", PASSWORD)
    client.send_chat("salam")
    client.close()
    wire.wait()

    readable = _what_a_spy_can_read(wire.taps[0])
    # The spy's view is real: the plaintext HELLO (with the public key) is readable.
    assert any(b"BEGIN PUBLIC KEY" in part for part in readable)
    for secret in (PASSWORD, WRONG_PASSWORD, token):
        for form in (secret.encode("utf-8"), secret.encode("utf-8").hex().encode("ascii")):
            assert not any(form in part for part in readable), f"{secret!r} is on the wire"


# ------------------------------------------------------------------ 4. chat before login


@pytest.mark.parametrize(
    "token",
    [_NO_TOKEN, None, "", "made-up-token", 12345],
    ids=["no-token", "null", "empty", "made-up", "not-a-string"],
)
def test_chat_before_login_rejected(token, new_client):
    """An attacker connects (the handshake is open to anyone) but never logs in, then sends
    chat messages with no token or a made-up one. Every request must get AUTH_FAIL and reach
    nobody. The connection stays usable: once the same client logs in, it can chat."""
    sara = new_client()
    sara.register("sara", PASSWORD)
    sara.login("sara", PASSWORD)  # online: she would get any message that slips through

    mallory = new_client()
    for to in (None, "sara"):  # to everyone, and to sara only
        _send_raw(mallory, CHAT, token, **_chat_fields("fake news", to=to))
        assert _next(mallory)["type"] == "AUTH_FAIL"
    _send_raw(mallory, USERS, token)  # not even the list of who is online
    reply = _next(mallory)
    assert reply["type"] == "AUTH_FAIL"
    assert "users" not in reply

    mallory.register("mallory", PASSWORD)
    mallory.login("mallory", PASSWORD)
    mallory.send_chat("hi sara", to="sara")
    # Messages to sara go through one queue in order, so if any "fake news" had been
    # passed on, she would get it before this one.
    msg = _next(sara)
    assert (msg["type"], msg["from"], msg["text"]) == ("BROADCAST", "mallory", "hi sara")


# ------------------------------------------------------------------ 5. guessing passwords


def test_wrong_password_and_lockout_over_network(new_client, running_server, monkeypatch):
    """An attacker guesses sara's password over the network, opening a new connection for
    each guess. Every wrong guess gets the same answer as an unknown username. After
    MAX_FAILED_LOGINS guesses the account is locked: even the right password is refused,
    with that same answer, until LOCKOUT_SECONDS have passed."""
    clock = _Clock()
    monkeypatch.setattr(userstore_module, "time", clock)
    new_client().register("sara", PASSWORD)

    with pytest.raises(AuthenticationError) as unknown_user:
        new_client().login("nobody", PASSWORD)
    same_answer = str(unknown_user.value)

    for _ in range(MAX_FAILED_LOGINS):
        with pytest.raises(AuthenticationError) as guess:
            new_client().login("sara", WRONG_PASSWORD)  # reconnecting resets nothing
        assert str(guess.value) == same_answer

    # Locked. The answer does not say so, so the attacker learns nothing from it.
    for wait in (0, LOCKOUT_SECONDS - 5):
        clock.advance(wait)
        with pytest.raises(AuthenticationError) as locked:
            new_client().login("sara", PASSWORD)
        assert str(locked.value) == same_answer

    clock.advance(10)  # the lockout is over: sara can log in again
    token = new_client().login("sara", PASSWORD)
    assert running_server.sessions.validate(token) == "sara"


# ------------------------------------------------------------------ 8. expired token


def test_expired_token_rejected(new_client, running_server, monkeypatch):
    """A token stops working SESSION_TOKEN_TTL_SECONDS after login: on the connection
    that got it, and on any other one (an attacker who found the token somewhere). Nothing
    sent with it reaches anyone, and logging in again gives a new token, not the old one."""
    clock = _Clock()
    monkeypatch.setattr(sessions_module, "time", clock)
    sara, karim = new_client(), new_client()
    for client, name in ((sara, "sara"), (karim, "karim")):
        client.register(name, PASSWORD)
    old_token = sara.login("sara", PASSWORD)
    karim.login("karim", PASSWORD)
    sara.send_chat("before")
    assert _next(karim)["text"] == "before"  # the token works while it is fresh

    clock.advance(SESSION_TOKEN_TTL_SECONDS + 1)
    sara.send_chat("after expiry")
    assert _next(sara)["type"] == "AUTH_FAIL"
    sara.request_users()
    assert _next(sara)["type"] == "AUTH_FAIL"
    thief = new_client()
    _send_raw(thief, CHAT, old_token, **_chat_fields("from the thief"))
    assert _next(thief)["type"] == "AUTH_FAIL"

    # Both log in again (karim's token expired too). The old token stays dead.
    karim.login("karim", PASSWORD)
    new_token = sara.login("sara", PASSWORD)
    assert new_token != old_token
    _send_raw(thief, CHAT, old_token, **_chat_fields("from the thief"))
    assert _next(thief)["type"] == "AUTH_FAIL"
    sara.send_chat("new login")
    # In order, so karim would see "after expiry" or the thief's message first if they
    # had been passed on.
    assert _next(karim)["text"] == "new login"


# ------------------------------------------------------------------ helpers for 1, 2, 3


class _Recorder:
    """Takes the place of the client's socket: keeps the bytes instead of sending them."""

    def __init__(self):
        self.data = bytearray()

    def sendall(self, data):
        self.data.extend(data)


def _intercept(client, action):
    """The attacker holds back the frames the client sends during action. Returns them."""
    channel = client._connected()
    real_sock, recorder = channel.sock, _Recorder()
    channel.sock = recorder
    try:
        action()
    finally:
        channel.sock = real_sock
    return _frames(bytes(recorder.data))


def _inject(client, frame):
    """The attacker puts a frame on the client's connection to the server."""
    send_frame(client._connected().sock, frame)


def _got_nothing(receiver, name, new_client):
    """Someone else now sends receiver a message. Messages to one user go through one queue
    in order, so if receiver gets this one first, nothing from the attack reached them."""
    omar = new_client()
    omar.register("omar", PASSWORD)
    omar.login("omar", PASSWORD)
    omar.send_chat("control", to=name)
    msg = _next(receiver)
    return (msg["from"], msg["text"]) == ("omar", "control")


def _sara_and_karim(new_client):
    """Two users, both logged in. sara sends, karim receives."""
    sara, karim = new_client(), new_client()
    for client, name in ((sara, "sara"), (karim, "karim")):
        client.register(name, PASSWORD)
        client.login(name, PASSWORD)
    return sara, karim


# ------------------------------------------------------------------ 1. tampered frame


def test_tampered_frame_rejected(new_client):
    """The attacker flips one bit of the ciphertext of sara's message on its way to the
    server. The GCM tag no longer matches, so the server drops the connection and the
    changed message reaches nobody."""
    sara, karim = _sara_and_karim(new_client)
    (frame,) = _intercept(sara, lambda: sara.send_chat("pay karim 100", to="karim"))
    frame["ct"] = flip_byte(frame["ct"])
    _inject(sara, frame)

    with pytest.raises(ConnectionError):
        _next(sara)  # the server hung up without an answer
    assert _got_nothing(karim, "karim", new_client)


# ------------------------------------------------------------------ 2. replayed frame


def test_replayed_frame_rejected(new_client):
    """The attacker records sara's message and sends it to the server a second time. The
    copy is still a valid ciphertext, but its sequence number was already used, so the
    server refuses it and karim gets the message only once."""
    sara, karim = _sara_and_karim(new_client)
    (frame,) = _intercept(sara, lambda: sara.send_chat("pay karim 100", to="karim"))
    _inject(sara, frame)  # the real message goes through
    msg = _next(karim)
    assert (msg["from"], msg["text"]) == ("sara", "pay karim 100")

    _inject(sara, frame)  # the replay
    reply = _next(sara)
    assert reply["type"] == "ERROR"
    assert "bad seq" in reply["reason"]
    assert _got_nothing(karim, "karim", new_client)


# ------------------------------------------------------------------ 3. reordered frames


def test_reordered_frames_rejected(new_client):
    """The attacker holds back two of sara's messages and sends them in the wrong order.
    The server expects the next sequence number, so it refuses the first frame that
    arrives and neither message reaches karim."""
    sara, karim = _sara_and_karim(new_client)

    def send_two():
        sara.send_chat("first", to="karim")
        sara.send_chat("second", to="karim")

    first, second = _intercept(sara, send_two)
    _inject(sara, second)
    _inject(sara, first)

    reply = _next(sara)
    assert reply["type"] == "ERROR"
    assert "bad seq" in reply["reason"]
    assert _got_nothing(karim, "karim", new_client)


# ------------------------------------------------------------------ 10. chat log tamper


def test_chatlog_tamper_detected(tmp_path):
    """Someone with access to the disk flips one bit of a saved message in sara's chat log.
    Reading the log must fail with IntegrityError instead of showing the changed text."""
    path = tmp_path / "sara.log"
    log = EncryptedChatLog(str(path), PASSWORD)
    log.append({"from": "karim", "to": "sara", "text": "meet at 5"})
    blob = json.loads(path.read_text())
    blob["ciphertext"] = flip_byte(blob["ciphertext"])
    path.write_text(json.dumps(blob) + "\n")

    with pytest.raises(IntegrityError):
        log.read_all()
