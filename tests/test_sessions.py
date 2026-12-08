"""Tests for scs/auth/sessions.py (Karim Marwan)."""

from __future__ import annotations

import threading
import time

import pytest

from scs.auth.sessions import SessionManager
from scs.config import SESSION_TOKEN_TTL_SECONDS
from scs.errors import AuthenticationError


@pytest.fixture
def clock(monkeypatch):
    """Fake time.time that tests move forward by hand instead of sleeping."""
    now = [1_000_000.0]
    monkeypatch.setattr(time, "time", lambda: now[0])
    return now


@pytest.fixture
def sessions():
    return SessionManager()


def _error_message(sessions: SessionManager, token) -> str:
    with pytest.raises(AuthenticationError) as excinfo:
        sessions.validate(token)
    return str(excinfo.value)


# --------------------------------------------------------------- K3: issue/validate


def test_token_issue_validate(sessions):
    token = sessions.issue("alice")
    assert sessions.validate(token) == "alice"
    assert sessions.validate(token) == "alice"  # validating does not use the token up


def test_token_length_at_least_43(sessions):
    token = sessions.issue("alice")
    assert len(token) >= 43


def test_token_is_url_safe(sessions):
    token = sessions.issue("alice")
    allowed = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
    assert set(token) <= allowed


def test_tokens_unique(sessions):
    tokens = {sessions.issue("alice") for _ in range(1000)}
    assert len(tokens) == 1000


def test_tokens_unique_across_managers():
    assert SessionManager().issue("alice") != SessionManager().issue("alice")


def test_each_token_maps_to_its_own_user(sessions):
    alice = sessions.issue("alice")
    bob = sessions.issue("bob")
    assert sessions.validate(alice) == "alice"
    assert sessions.validate(bob) == "bob"


def test_same_user_can_hold_several_tokens(sessions):
    first = sessions.issue("alice")
    second = sessions.issue("alice")
    assert first != second
    assert sessions.validate(first) == "alice"
    assert sessions.validate(second) == "alice"


@pytest.mark.parametrize("bad", ["", "not-a-token", "x" * 43, None, 123, b"bytes", "\ud800"])
def test_unknown_or_malformed_token_rejected(sessions, bad):
    sessions.issue("alice")
    with pytest.raises(AuthenticationError):
        sessions.validate(bad)


def test_altered_token_rejected(sessions):
    token = sessions.issue("alice")
    altered = token[:-1] + ("A" if token[-1] != "A" else "B")
    with pytest.raises(AuthenticationError):
        sessions.validate(altered)


@pytest.mark.parametrize("bad", ["", None, 42])
def test_issue_rejects_bad_username(sessions, bad):
    with pytest.raises(ValueError):
        sessions.issue(bad)


# --------------------------------------------------------------------- K3: expiry


def test_token_expiry(sessions, clock):
    token = sessions.issue("alice")
    clock[0] += SESSION_TOKEN_TTL_SECONDS - 1
    assert sessions.validate(token) == "alice"
    clock[0] += 1  # exactly at the TTL the token is dead
    with pytest.raises(AuthenticationError):
        sessions.validate(token)


def test_expired_token_stays_dead(sessions, clock):
    token = sessions.issue("alice")
    clock[0] += SESSION_TOKEN_TTL_SECONDS
    with pytest.raises(AuthenticationError):
        sessions.validate(token)
    clock[0] -= SESSION_TOKEN_TTL_SECONDS  # even if the clock goes back
    with pytest.raises(AuthenticationError):
        sessions.validate(token)


def test_use_does_not_extend_expiry(sessions, clock):
    token = sessions.issue("alice")
    for _ in range(10):
        clock[0] += SESSION_TOKEN_TTL_SECONDS / 10 - 1
        sessions.validate(token)
    clock[0] += 10
    with pytest.raises(AuthenticationError):
        sessions.validate(token)


def test_custom_ttl(clock):
    sessions = SessionManager(ttl_seconds=5)
    token = sessions.issue("alice")
    clock[0] += 4.9
    assert sessions.validate(token) == "alice"
    clock[0] += 0.1
    with pytest.raises(AuthenticationError):
        sessions.validate(token)


@pytest.mark.parametrize("bad", [0, -1])
def test_ttl_must_be_positive(bad):
    with pytest.raises(ValueError):
        SessionManager(ttl_seconds=bad)


def test_expired_tokens_purged_on_issue(sessions, clock):
    for _ in range(5):
        sessions.issue("alice")
    clock[0] += SESSION_TOKEN_TTL_SECONDS
    fresh = sessions.issue("bob")
    assert len(sessions) == 1
    assert sessions.validate(fresh) == "bob"


# --------------------------------------------------------------------- K3: revoke


def test_token_revoke(sessions):
    token = sessions.issue("alice")
    sessions.revoke(token)
    with pytest.raises(AuthenticationError):
        sessions.validate(token)


def test_revoke_only_affects_that_token(sessions):
    first = sessions.issue("alice")
    second = sessions.issue("alice")
    bob = sessions.issue("bob")
    sessions.revoke(first)
    assert sessions.validate(second) == "alice"
    assert sessions.validate(bob) == "bob"


@pytest.mark.parametrize("bad", ["", "never-issued", None, 7])
def test_revoke_unknown_token_is_harmless(sessions, bad):
    token = sessions.issue("alice")
    sessions.revoke(bad)
    assert sessions.validate(token) == "alice"


def test_revoke_twice_is_harmless(sessions):
    token = sessions.issue("alice")
    sessions.revoke(token)
    sessions.revoke(token)
    with pytest.raises(AuthenticationError):
        sessions.validate(token)


def test_revoke_user(sessions):
    a1 = sessions.issue("alice")
    a2 = sessions.issue("alice")
    bob = sessions.issue("bob")
    assert sessions.revoke_user("alice") == 2
    for token in (a1, a2):
        with pytest.raises(AuthenticationError):
            sessions.validate(token)
    assert sessions.validate(bob) == "bob"
    assert sessions.revoke_user("alice") == 0


# -------------------------------------------------------- no information leaks


def test_same_error_for_unknown_expired_and_revoked(sessions, clock):
    unknown = _error_message(sessions, "never-issued")

    expired_token = sessions.issue("alice")
    clock[0] += SESSION_TOKEN_TTL_SECONDS
    expired = _error_message(sessions, expired_token)

    revoked_token = sessions.issue("alice")
    sessions.revoke(revoked_token)
    revoked = _error_message(sessions, revoked_token)

    assert unknown == expired == revoked


def test_raw_token_not_stored(sessions):
    token = sessions.issue("alice")
    assert token not in repr(vars(sessions))
    assert token.encode() not in repr(vars(sessions)).encode()


# ---------------------------------------------------------------- thread safety


def test_concurrent_issue_validate_revoke(sessions):
    per_thread = 200
    errors: list[BaseException] = []
    issued: list[list[str]] = []
    barrier = threading.Barrier(8)

    def worker(n: int) -> None:
        try:
            name = f"user{n}"
            barrier.wait()
            mine = [sessions.issue(name) for _ in range(per_thread)]
            for token in mine:
                assert sessions.validate(token) == name
            for token in mine[::2]:
                sessions.revoke(token)
            issued.append(mine)
        except BaseException as exc:  # noqa: BLE001 - re-raised in the main thread
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    all_tokens = [token for mine in issued for token in mine]
    assert len(set(all_tokens)) == 8 * per_thread
    assert len(sessions) == 8 * per_thread // 2
    for mine in issued:
        for i, token in enumerate(mine):
            if i % 2 == 0:
                with pytest.raises(AuthenticationError):
                    sessions.validate(token)
            else:
                assert sessions.validate(token).startswith("user")
