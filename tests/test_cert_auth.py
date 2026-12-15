"""Tests for scs/auth/cert_auth.py (Karim Marwan)."""

from __future__ import annotations

import threading
import time

import pytest

from scs.auth.cert_auth import (
    CHALLENGE_BYTES,
    CHALLENGE_TTL_SECONDS,
    ChallengeStore,
    make_challenge,
    sign_challenge,
    verify_challenge,
)
from scs.crypto.asymmetric import sign


@pytest.fixture
def clock(monkeypatch):
    """Fake time.time that tests move forward by hand instead of sleeping."""
    now = [1_000_000.0]
    monkeypatch.setattr(time, "time", lambda: now[0])
    return now


@pytest.fixture
def store():
    return ChallengeStore()


# ------------------------------------------------------------------ challenges


def test_make_challenge_length_and_random():
    challenges = {make_challenge() for _ in range(100)}
    assert len(challenges) == 100
    assert all(isinstance(c, bytes) and len(c) == CHALLENGE_BYTES for c in challenges)


# ----------------------------------------------------------- sign / verify (K4)


def test_cert_login_ok(rsa_key):
    challenge = make_challenge()
    signature = sign_challenge(rsa_key, challenge, "alice")
    assert verify_challenge(rsa_key.publickey(), challenge, "alice", signature)


def test_cert_login_wrong_user(rsa_key):
    challenge = make_challenge()
    signature = sign_challenge(rsa_key, challenge, "alice")
    assert not verify_challenge(rsa_key.publickey(), challenge, "mallory", signature)


def test_cert_login_wrong_challenge(rsa_key):
    signature = sign_challenge(rsa_key, make_challenge(), "alice")
    assert not verify_challenge(rsa_key.publickey(), make_challenge(), "alice", signature)


def test_cert_login_wrong_key(rsa_key, other_rsa_key):
    challenge = make_challenge()
    signature = sign_challenge(other_rsa_key, challenge, "alice")
    assert not verify_challenge(rsa_key.publickey(), challenge, "alice", signature)


def test_cert_login_tampered_signature(rsa_key):
    challenge = make_challenge()
    signature = bytearray(sign_challenge(rsa_key, challenge, "alice"))
    signature[0] ^= 0x01
    assert not verify_challenge(rsa_key.publickey(), challenge, "alice", bytes(signature))


def test_signature_bound_to_login_purpose(rsa_key):
    """A plain signature over the raw challenge (e.g. from another protocol step) is refused."""
    challenge = make_challenge()
    raw_signature = sign(rsa_key, challenge)
    assert not verify_challenge(rsa_key.publickey(), challenge, "alice", raw_signature)


def test_pipe_in_username_does_not_confuse_message(rsa_key):
    challenge = make_challenge()
    signature = sign_challenge(rsa_key, challenge, "a|b")
    assert verify_challenge(rsa_key.publickey(), challenge, "a|b", signature)
    assert not verify_challenge(rsa_key.publickey(), challenge, "a", signature)


@pytest.mark.parametrize(
    "challenge, username, signature",
    [
        (b"short", "alice", b"x" * 256),
        (None, "alice", b"x" * 256),
        (b"\x00" * CHALLENGE_BYTES, "", b"x" * 256),
        (b"\x00" * CHALLENGE_BYTES, None, b"x" * 256),
        (b"\x00" * CHALLENGE_BYTES, "alice", b""),
        (b"\x00" * CHALLENGE_BYTES, "alice", "not-bytes"),
    ],
)
def test_verify_rejects_malformed_input_without_raising(rsa_key, challenge, username, signature):
    assert verify_challenge(rsa_key.publickey(), challenge, username, signature) is False


def test_sign_rejects_bad_challenge(rsa_key):
    with pytest.raises(ValueError):
        sign_challenge(rsa_key, b"too short", "alice")


# ------------------------------------------------------------- ChallengeStore


def test_challenge_single_use(rsa_key, store):
    challenge = store.issue("alice")
    signature = sign_challenge(rsa_key, challenge, "alice")

    assert store.consume("alice", challenge)
    assert verify_challenge(rsa_key.publickey(), challenge, "alice", signature)

    # Replaying the same CERT_LOGIN: the server no longer holds that challenge.
    assert not store.consume("alice", challenge)


def test_failed_attempt_also_uses_up_challenge(store):
    challenge = store.issue("alice")
    assert not store.consume("alice", make_challenge())
    assert not store.consume("alice", challenge)


def test_new_issue_replaces_old_challenge(store):
    old = store.issue("alice")
    new = store.issue("alice")
    assert old != new
    assert not store.consume("alice", old)
    assert not store.consume("alice", new)  # the failed attempt above used it up

    newest = store.issue("alice")
    assert store.consume("alice", newest)


def test_challenge_is_per_user(store):
    alice = store.issue("alice")
    assert not store.consume("bob", alice)
    assert store.consume("alice", alice)


def test_challenge_expires(clock, store):
    challenge = store.issue("alice")
    clock[0] += CHALLENGE_TTL_SECONDS
    assert store.pending("alice") is None
    assert not store.consume("alice", challenge)


def test_challenge_valid_before_expiry(clock, store):
    challenge = store.issue("alice")
    clock[0] += CHALLENGE_TTL_SECONDS - 1
    assert store.pending("alice") == challenge
    assert store.consume("alice", challenge)


def test_expired_entries_are_dropped(clock, store):
    store.issue("alice")
    clock[0] += CHALLENGE_TTL_SECONDS
    store.issue("bob")
    assert "alice" not in store._pending


def test_consume_unknown_user(store):
    assert not store.consume("nobody", make_challenge())


def test_consume_rejects_non_bytes(store):
    store.issue("alice")
    assert not store.consume("alice", "not-bytes")


def test_store_rejects_bad_arguments():
    with pytest.raises(ValueError):
        ChallengeStore(ttl_seconds=0)
    with pytest.raises(ValueError):
        ChallengeStore().issue("")


def test_concurrent_issue_and_consume(store):
    errors: list[str] = []

    def worker(i: int) -> None:
        name = f"user{i}"
        for _ in range(50):
            challenge = store.issue(name)
            if not store.consume(name, challenge):
                errors.append(name)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
