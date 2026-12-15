"""Tests for scs/auth/handlers.py (Karim Marwan, PLAN.md task K5)."""

from __future__ import annotations

import base64
import time

import pytest

from scs.auth.cert_auth import ChallengeStore, sign_challenge
from scs.auth.handlers import (
    AUTH_MESSAGE_TYPES,
    MALFORMED_REQUEST,
    AuthHandlers,
)
from scs.auth.sessions import SessionManager
from scs.auth.userstore import INVALID_CREDENTIALS, UserStore
from scs.config import MAX_FAILED_LOGINS
from scs.crypto.asymmetric import public_key_to_pem
from scs.net.protocol import (
    AUTH_FAIL,
    AUTH_OK,
    CERT_CHALLENGE,
    CERT_LOGIN,
    CERT_LOGIN_START,
    LOGIN,
    REGISTER,
)

PASSWORD = "correct horse 9"


@pytest.fixture
def auth(tmp_path):
    users = UserStore(str(tmp_path / "users.json"), iterations=1_000)
    return AuthHandlers(users, SessionManager(), ChallengeStore())


@pytest.fixture
def clock(monkeypatch):
    """Fake time.time that tests move forward by hand instead of sleeping."""
    now = [1_000_000.0]
    monkeypatch.setattr(time, "time", lambda: now[0])
    return now


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def pem_text(key) -> str:
    return public_key_to_pem(key).decode("ascii")


def register(auth, username="alice", password=PASSWORD, **extra):
    return auth.handle({"type": REGISTER, "username": username, "password": password, **extra})


def login(auth, username="alice", password=PASSWORD):
    return auth.handle({"type": LOGIN, "username": username, "password": password})


def start_cert(auth, username="alice"):
    return auth.handle({"type": CERT_LOGIN_START, "username": username})


def finish_cert(auth, username, challenge: bytes, signature: bytes):
    return auth.handle(
        {
            "type": CERT_LOGIN,
            "username": username,
            "challenge": b64(challenge),
            "signature": b64(signature),
        }
    )


def cert_login(auth, private_key, username="alice"):
    reply = start_cert(auth, username)
    assert reply["type"] == CERT_CHALLENGE
    challenge = base64.b64decode(reply["challenge"])
    return finish_cert(auth, username, challenge, sign_challenge(private_key, challenge, username))


# ------------------------------------------------------------------ register


def test_register_ok(auth):
    assert register(auth) == {"type": AUTH_OK, "username": "alice"}
    assert auth.users.exists("alice")


def test_register_does_not_log_in(auth):
    assert "token" not in register(auth)
    assert len(auth.sessions) == 0


def test_register_duplicate(auth):
    register(auth)
    reply = register(auth)
    assert reply["type"] == AUTH_FAIL
    assert "taken" in reply["reason"]


def test_register_weak_password_explains_policy(auth):
    reply = register(auth, password="short")
    assert reply["type"] == AUTH_FAIL
    assert "8 characters" in reply["reason"]
    assert not auth.users.exists("alice")


def test_register_bad_username(auth):
    assert register(auth, username="a b")["type"] == AUTH_FAIL


def test_register_with_public_key(auth, rsa_key):
    assert register(auth, pub_pem=pem_text(rsa_key))["type"] == AUTH_OK
    assert auth.users.get_public_key("alice") == public_key_to_pem(rsa_key)


@pytest.mark.parametrize("pub_pem", ["not a key", "ünïcode"])
def test_register_rejects_bad_public_key(auth, pub_pem):
    assert register(auth, pub_pem=pub_pem)["type"] == AUTH_FAIL
    assert not auth.users.exists("alice")


def test_register_rejects_private_key(auth, rsa_key):
    private_pem = rsa_key.export_key("PEM").decode("ascii")
    assert register(auth, pub_pem=private_pem)["type"] == AUTH_FAIL
    assert not auth.users.exists("alice")


# ------------------------------------------------------------------ password login


def test_login_ok_returns_valid_token(auth):
    register(auth)
    reply = login(auth)
    assert reply["type"] == AUTH_OK
    assert reply["username"] == "alice"
    assert auth.sessions.validate(reply["token"]) == "alice"


def test_login_tokens_differ(auth):
    register(auth)
    assert login(auth)["token"] != login(auth)["token"]


def test_login_same_reply_unknown_user_and_wrong_password(auth):
    register(auth)
    wrong_password = login(auth, password="wrong password 1")
    unknown_user = login(auth, username="mallory")
    assert wrong_password == unknown_user == {"type": AUTH_FAIL, "reason": INVALID_CREDENTIALS}


def test_login_locked_account_same_reply(auth):
    register(auth)
    for _ in range(MAX_FAILED_LOGINS):
        login(auth, password="wrong password 1")
    assert login(auth) == {"type": AUTH_FAIL, "reason": INVALID_CREDENTIALS}


# ------------------------------------------------------------------ certificate login


def test_cert_login_ok(auth, rsa_key):
    register(auth, pub_pem=pem_text(rsa_key))
    reply = cert_login(auth, rsa_key)
    assert reply["type"] == AUTH_OK
    assert auth.sessions.validate(reply["token"]) == "alice"


def test_cert_challenge_is_32_random_bytes(auth, rsa_key):
    register(auth, pub_pem=pem_text(rsa_key))
    first = base64.b64decode(start_cert(auth)["challenge"])
    second = base64.b64decode(start_cert(auth)["challenge"])
    assert len(first) == len(second) == 32
    assert first != second


def test_cert_login_wrong_key(auth, rsa_key, other_rsa_key):
    register(auth, pub_pem=pem_text(rsa_key))
    assert cert_login(auth, other_rsa_key) == {"type": AUTH_FAIL, "reason": INVALID_CREDENTIALS}


def test_cert_login_signature_for_other_user(auth, rsa_key):
    register(auth, pub_pem=pem_text(rsa_key))
    challenge = base64.b64decode(start_cert(auth)["challenge"])
    signature = sign_challenge(rsa_key, challenge, "bob")
    assert finish_cert(auth, "alice", challenge, signature)["type"] == AUTH_FAIL


def test_cert_login_wrong_challenge(auth, rsa_key):
    register(auth, pub_pem=pem_text(rsa_key))
    start_cert(auth)
    made_up = bytes(32)
    reply = finish_cert(auth, "alice", made_up, sign_challenge(rsa_key, made_up, "alice"))
    assert reply["type"] == AUTH_FAIL


def test_cert_login_replay_fails(auth, rsa_key):
    register(auth, pub_pem=pem_text(rsa_key))
    challenge = base64.b64decode(start_cert(auth)["challenge"])
    signature = sign_challenge(rsa_key, challenge, "alice")
    assert finish_cert(auth, "alice", challenge, signature)["type"] == AUTH_OK
    assert finish_cert(auth, "alice", challenge, signature)["type"] == AUTH_FAIL


def test_cert_login_failed_attempt_uses_up_challenge(auth, rsa_key):
    register(auth, pub_pem=pem_text(rsa_key))
    challenge = base64.b64decode(start_cert(auth)["challenge"])
    finish_cert(auth, "alice", challenge, b"\x00" * 256)
    good = sign_challenge(rsa_key, challenge, "alice")
    assert finish_cert(auth, "alice", challenge, good)["type"] == AUTH_FAIL


def test_cert_login_expired_challenge(auth, rsa_key, clock):
    register(auth, pub_pem=pem_text(rsa_key))
    challenge = base64.b64decode(start_cert(auth)["challenge"])
    clock[0] += 61
    signature = sign_challenge(rsa_key, challenge, "alice")
    assert finish_cert(auth, "alice", challenge, signature)["type"] == AUTH_FAIL


def test_cert_login_without_start_fails(auth, rsa_key):
    register(auth, pub_pem=pem_text(rsa_key))
    challenge = bytes(range(32))
    signature = sign_challenge(rsa_key, challenge, "alice")
    assert finish_cert(auth, "alice", challenge, signature)["type"] == AUTH_FAIL


def test_cert_start_unknown_user_looks_normal(auth, rsa_key):
    """No user enumeration: unknown users and users without a key get a challenge too."""
    register(auth, pub_pem=pem_text(rsa_key))
    register(auth, username="nokey")
    for name in ("mallory", "nokey"):
        reply = start_cert(auth, name)
        assert reply["type"] == CERT_CHALLENGE
        assert len(base64.b64decode(reply["challenge"])) == 32
        assert auth.challenges.pending(name) is None  # nothing stored for them


def test_cert_login_unknown_user_same_reply(auth, rsa_key):
    register(auth, pub_pem=pem_text(rsa_key))
    assert cert_login(auth, rsa_key, username="mallory") == {
        "type": AUTH_FAIL,
        "reason": INVALID_CREDENTIALS,
    }


# ------------------------------------------------------------------ malformed input


@pytest.mark.parametrize(
    "msg",
    [
        {"type": LOGIN},
        {"type": LOGIN, "username": 5, "password": PASSWORD},
        {"type": LOGIN, "username": "alice", "password": ["x"]},
        {"type": REGISTER, "username": None, "password": PASSWORD},
        {"type": REGISTER, "username": "alice", "password": PASSWORD, "pub_pem": 7},
        {"type": CERT_LOGIN_START},
        {"type": CERT_LOGIN_START, "username": {"a": 1}},
        {"type": CERT_LOGIN, "username": "alice"},
        {"type": CERT_LOGIN, "username": "alice", "challenge": "!!", "signature": "!!"},
        {"type": CERT_LOGIN, "username": "alice", "challenge": 1, "signature": 2},
        {"type": "CHAT"},
        {},
    ],
)
def test_malformed_messages_never_raise(auth, rsa_key, msg):
    register(auth, pub_pem=pem_text(rsa_key))
    start_cert(auth)
    assert auth.handle(msg)["type"] == AUTH_FAIL


def test_handle_non_dict():
    auth = AuthHandlers.__new__(AuthHandlers)
    assert auth.handle("LOGIN") == {"type": AUTH_FAIL, "reason": MALFORMED_REQUEST}


def test_auth_message_types():
    assert AUTH_MESSAGE_TYPES == {REGISTER, LOGIN, CERT_LOGIN_START, CERT_LOGIN}


def test_password_never_in_reply(auth):
    for reply in (register(auth), login(auth), login(auth, password="wrong password 1")):
        assert PASSWORD not in repr(reply)
