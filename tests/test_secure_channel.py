"""Tests for scs/net/secure_channel.py (Adam).

The attacks follow Section 1 (active attacks: replay, modification of content and
order) and the anti-replay idea of IPsec ESP (lecture Ch20).
"""

import base64
import socket
import threading

import pytest

from scs.crypto.symmetric import encrypt, generate_key
from scs.errors import IntegrityError, ProtocolError
from scs.net.framing import recv_frame, send_frame
from scs.net.secure_channel import SecureChannel
from tests.helpers import DEEP_JSON, HUGE_NUMBER_JSON, flip_byte

C2S = generate_key()  # client -> server key
S2C = generate_key()  # server -> client key


def _pair():
    a, b = socket.socketpair()
    a.settimeout(5)
    b.settimeout(5)
    return a, b


@pytest.fixture
def direct():
    """Client and server channels connected directly."""
    a, b = _pair()
    client = SecureChannel(a, send_key=C2S, recv_key=S2C, is_server=False)
    server = SecureChannel(b, send_key=S2C, recv_key=C2S, is_server=True)
    yield client, server
    client.close()
    server.close()


@pytest.fixture
def mitm():
    """client -> attacker -> server. The attacker reads frames from `tap` and writes
    whatever it wants into `inject`, which the server reads."""
    a1, tap = _pair()
    inject, b2 = _pair()
    client = SecureChannel(a1, send_key=C2S, recv_key=S2C, is_server=False)
    server = SecureChannel(b2, send_key=S2C, recv_key=C2S, is_server=True)
    yield client, tap, inject, server
    for s in (client, server):
        s.close()
    tap.close()
    inject.close()


def _capture(client, tap, *msgs):
    """Client sends msgs; the attacker catches the raw frames."""
    frames = []
    for m in msgs:
        client.send(m)
        frames.append(recv_frame(tap))
    return frames


# ------------------------------------------------------------------ normal use


def test_round_trip_both_ways(direct):
    client, server = direct
    for i in range(3):
        client.send({"type": "CHAT", "n": i, "text": "salam ✓"})
        assert server.recv() == {"type": "CHAT", "n": i, "text": "salam ✓"}
    server.send({"type": "AUTH_OK"})
    assert client.recv() == {"type": "AUTH_OK"}


def test_frame_on_the_wire_is_encrypted(mitm):
    client, tap, _, _ = mitm
    (frame,) = _capture(client, tap, {"text": "secret words"})
    assert set(frame) == {"type", "seq", "nonce", "ct", "tag"}
    assert frame["type"] == "ENC" and frame["seq"] == 1
    assert b"secret" not in base64.b64decode(frame["ct"])


def test_threads_can_send_at_the_same_time(direct):
    client, server = direct

    def worker(name):
        for i in range(50):
            client.send({"from": name, "n": i})

    threads = [threading.Thread(target=worker, args=(n,)) for n in ("a", "b")]
    for t in threads:
        t.start()
    got = [server.recv() for _ in range(100)]
    for t in threads:
        t.join()
    for name in ("a", "b"):
        assert [m["n"] for m in got if m["from"] == name] == list(range(50))


# ------------------------------------------------------------------ rekey


def test_rekey_changes_both_keys_and_messages_keep_flowing(direct):
    client, server = direct
    server.send({"n": 0})  # still on the way, encrypted with the old key
    client.rekey()
    client.send({"n": 1})
    assert server.recv() == {"n": 1}
    server.send({"n": 2})
    assert [client.recv(), client.recv()] == [{"n": 0}, {"n": 2}]

    assert client.send_key == server.recv_key
    assert server.send_key == client.recv_key
    assert not {client.send_key, server.send_key} & {C2S, S2C}


def test_both_sides_can_rekey_at_the_same_time(direct):
    client, server = direct
    client.rekey()
    server.rekey()
    client.send({"n": 1})
    server.send({"n": 2})
    assert server.recv() == {"n": 1}
    assert client.recv() == {"n": 2}
    client.send({"n": 3})
    assert server.recv() == {"n": 3}


def test_keys_change_by_themselves_after_many_messages(direct, monkeypatch):
    monkeypatch.setattr("scs.net.secure_channel.REKEY_AFTER_MESSAGES", 3)
    client, server = direct
    keys = []
    for n in range(7):
        client.send({"n": n})
        assert server.recv() == {"n": n}
        keys.append(server.recv_key)
    assert [keys.count(k) for k in dict.fromkeys(keys)] == [3, 3, 1]


def test_rekey_while_other_threads_are_sending(direct):
    client, server = direct
    threads = [
        threading.Thread(target=lambda: [client.send({"n": n}) for n in range(50)])
        for _ in range(2)
    ]
    threads.insert(1, threading.Thread(target=client.rekey))
    for t in threads:
        t.start()
    got = [server.recv()["n"] for _ in range(100)]
    for t in threads:
        t.join()
    assert sorted(got) == sorted([*range(50)] * 2)


# ------------------------------------------------------------------ attacks


def test_replayed_frame_is_rejected(mitm):
    client, tap, inject, server = mitm
    (f1,) = _capture(client, tap, {"text": "pay 100"})
    send_frame(inject, f1)
    assert server.recv() == {"text": "pay 100"}
    send_frame(inject, f1)  # same frame again
    with pytest.raises(ProtocolError):
        server.recv()


def test_reordered_frame_is_rejected(mitm):
    client, tap, inject, server = mitm
    _, f2 = _capture(client, tap, {"n": 1}, {"n": 2})
    send_frame(inject, f2)  # frame 2 before frame 1 (also what a dropped frame looks like)
    with pytest.raises(ProtocolError):
        server.recv()


@pytest.mark.parametrize("field", ["ct", "tag", "nonce"])
def test_tampered_frame_is_rejected(mitm, field):
    client, tap, inject, server = mitm
    (f1,) = _capture(client, tap, {"text": "meet at 3 pm"})
    f1[field] = flip_byte(f1[field])
    send_frame(inject, f1)
    with pytest.raises(IntegrityError):
        server.recv()


def test_changed_seq_is_rejected(mitm):
    """Attacker drops frame 1 and relabels frame 2 as seq 1: the AAD no longer matches."""
    client, tap, inject, server = mitm
    _, f2 = _capture(client, tap, {"n": 1}, {"n": 2})
    f2["seq"] = 1
    send_frame(inject, f2)
    with pytest.raises(IntegrityError):
        server.recv()


def test_wrong_direction_key_is_rejected():
    a, b = _pair()
    client = SecureChannel(a, send_key=C2S, recv_key=S2C, is_server=False)
    server = SecureChannel(b, send_key=C2S, recv_key=S2C, is_server=True)  # keys swapped
    client.send({"text": "hi"})
    with pytest.raises(IntegrityError):
        server.recv()
    client.close()
    server.close()


def test_reflected_frame_is_rejected_even_with_one_key():
    """The direction label in the AAD stops reflection even if both directions shared a key."""
    a, b = _pair()
    server = SecureChannel(a, send_key=C2S, recv_key=C2S, is_server=True)
    server.send({"text": "hi"})
    frame = recv_frame(b)
    send_frame(b, frame)  # bounce the server's own frame back to it
    with pytest.raises(IntegrityError):
        server.recv()
    server.close()
    b.close()


@pytest.mark.parametrize(
    "frame",
    [
        {"type": "HELLO", "seq": 1},
        {"type": "ENC"},
        {"type": "ENC", "seq": "1"},
        {"type": "ENC", "seq": True},
    ],
)
def test_malformed_frame_is_rejected(mitm, frame):
    _, _, inject, server = mitm
    send_frame(inject, frame)
    with pytest.raises(ProtocolError):
        server.recv()


@pytest.mark.parametrize("plaintext", [HUGE_NUMBER_JSON, DEEP_JSON], ids=["huge number", "deep"])
def test_encrypted_json_that_breaks_the_parser_is_rejected(mitm, plaintext):
    """The sender has the right key but is hostile: anyone can finish a handshake."""
    _, _, inject, server = mitm
    blob = encrypt(C2S, plaintext, aad=b"SCS1|C2S|1").to_dict()
    frame = {"type": "ENC", "seq": 1, "nonce": blob["nonce"]}
    frame |= {"ct": blob["ciphertext"], "tag": blob["tag"]}
    t = threading.Thread(target=send_frame, args=(inject, frame))
    t.start()
    with pytest.raises(ProtocolError):
        server.recv()
    t.join()


def test_missing_ciphertext_is_rejected(mitm):
    client, tap, inject, server = mitm
    (f1,) = _capture(client, tap, {"text": "hi"})
    del f1["ct"]
    send_frame(inject, f1)
    with pytest.raises(IntegrityError):
        server.recv()


def test_channel_keeps_working_after_a_rejected_frame(mitm):
    """A bad frame does not move the counter, so the real next frame is still accepted."""
    client, tap, inject, server = mitm
    (f1,) = _capture(client, tap, {"n": 1})
    bad = dict(f1, ct=flip_byte(f1["ct"]))
    send_frame(inject, bad)
    with pytest.raises(IntegrityError):
        server.recv()
    send_frame(inject, f1)
    assert server.recv() == {"n": 1}
