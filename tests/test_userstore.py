"""Tests for scs/auth/userstore.py (Karim Marwan)."""

from __future__ import annotations

import json
import threading
import time

import pytest

from scs.auth.userstore import UserStore
from scs.config import LOCKOUT_SECONDS, MAX_FAILED_LOGINS
from scs.errors import AuthenticationError, RegistrationError

FAST = 1_000  # low PBKDF2 iteration count keeps the suite quick
PASSWORD = "Secret123"
PEM = b"-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkq\n-----END PUBLIC KEY-----\n"


@pytest.fixture
def path(tmp_path):
    return str(tmp_path / "data" / "users.json")


@pytest.fixture
def store(path):
    return UserStore(path, iterations=FAST)


def _error_message(store: UserStore, username: str, password: str) -> str:
    with pytest.raises(AuthenticationError) as excinfo:
        store.authenticate(username, password)
    return str(excinfo.value)


def test_register_and_login(store):
    store.register("alice", PASSWORD)
    assert store.exists("alice")
    assert not store.exists("bob")
    store.authenticate("alice", PASSWORD)  # no exception means success


def test_missing_file_gives_empty_store(path):
    store = UserStore(path, iterations=FAST)
    assert not store.exists("alice")


def test_duplicate_user(store):
    store.register("alice", PASSWORD)
    with pytest.raises(RegistrationError):
        store.register("alice", "Different456")


@pytest.mark.parametrize("weak", ["short1", "nodigitshere", "12345678", ""])
def test_weak_password_rejected(store, weak):
    with pytest.raises(RegistrationError):
        store.register("alice", weak)
    assert not store.exists("alice")


@pytest.mark.parametrize("bad", ["ab", "a" * 33, "bad name", "bad-name", "émile", "", None])
def test_bad_username_rejected(store, bad):
    with pytest.raises(RegistrationError):
        store.register(bad, PASSWORD)


@pytest.mark.parametrize("good", ["abc", "a" * 32, "Alice_99"])
def test_good_usernames_accepted(store, good):
    store.register(good, PASSWORD)
    assert store.exists(good)


def test_same_error_unknown_user_and_bad_password(store):
    store.register("alice", PASSWORD)
    unknown = _error_message(store, "nobody", PASSWORD)
    wrong = _error_message(store, "alice", "Wrong9999")
    assert unknown == wrong


def test_lockout_and_expiry(store, monkeypatch):
    now = [1_000_000.0]
    monkeypatch.setattr(time, "time", lambda: now[0])
    store.register("alice", PASSWORD)

    for _ in range(MAX_FAILED_LOGINS):
        with pytest.raises(AuthenticationError):
            store.authenticate("alice", "Wrong9999")

    # Locked: even the correct password is refused.
    with pytest.raises(AuthenticationError):
        store.authenticate("alice", PASSWORD)

    # Still locked one second before the end.
    now[0] += LOCKOUT_SECONDS - 1
    with pytest.raises(AuthenticationError):
        store.authenticate("alice", PASSWORD)

    # Lock expires.
    now[0] += 1
    store.authenticate("alice", PASSWORD)


def test_failures_below_limit_do_not_lock_and_success_resets(store):
    store.register("alice", PASSWORD)
    for _ in range(MAX_FAILED_LOGINS - 1):
        with pytest.raises(AuthenticationError):
            store.authenticate("alice", "Wrong9999")
    store.authenticate("alice", PASSWORD)  # resets the counter
    for _ in range(MAX_FAILED_LOGINS - 1):
        with pytest.raises(AuthenticationError):
            store.authenticate("alice", "Wrong9999")
    store.authenticate("alice", PASSWORD)  # still not locked


def test_counter_restarts_after_lock_expires(store, monkeypatch):
    now = [1_000_000.0]
    monkeypatch.setattr(time, "time", lambda: now[0])
    store.register("alice", PASSWORD)
    for _ in range(MAX_FAILED_LOGINS):
        with pytest.raises(AuthenticationError):
            store.authenticate("alice", "Wrong9999")
    now[0] += LOCKOUT_SECONDS
    # One wrong try after expiry must not lock again straight away.
    with pytest.raises(AuthenticationError):
        store.authenticate("alice", "Wrong9999")
    store.authenticate("alice", PASSWORD)


def test_lockout_survives_restart(path, monkeypatch):
    now = [1_000_000.0]
    monkeypatch.setattr(time, "time", lambda: now[0])
    store = UserStore(path, iterations=FAST)
    store.register("alice", PASSWORD)
    for _ in range(MAX_FAILED_LOGINS):
        with pytest.raises(AuthenticationError):
            store.authenticate("alice", "Wrong9999")
    reopened = UserStore(path, iterations=FAST)
    with pytest.raises(AuthenticationError):
        reopened.authenticate("alice", PASSWORD)


def test_locked_account_gives_same_error_as_unknown_user(store, monkeypatch):
    now = [1_000_000.0]
    monkeypatch.setattr(time, "time", lambda: now[0])
    store.register("alice", PASSWORD)
    for _ in range(MAX_FAILED_LOGINS):
        with pytest.raises(AuthenticationError):
            store.authenticate("alice", "Wrong9999")
    locked = _error_message(store, "alice", PASSWORD)
    unknown = _error_message(store, "nobody", PASSWORD)
    assert locked == unknown
    assert "lock" not in locked.lower()


def test_no_plaintext_in_file(store, path):
    store.register("alice", PASSWORD)
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    assert PASSWORD not in text
    record = json.loads(text)["alice"]
    assert record["password_hash"].startswith("pbkdf2_sha256$")
    assert set(record) == {
        "password_hash",
        "created_at",
        "failed_attempts",
        "locked_until",
        "public_key_pem",
    }


def test_persistence(path):
    first = UserStore(path, iterations=FAST)
    first.register("alice", PASSWORD, public_key_pem=PEM)
    second = UserStore(path, iterations=FAST)
    assert second.exists("alice")
    second.authenticate("alice", PASSWORD)
    assert second.get_public_key("alice") == PEM


def test_public_key_set_and_get(store):
    store.register("alice", PASSWORD)
    assert store.get_public_key("alice") is None
    store.set_public_key("alice", PEM)
    assert store.get_public_key("alice") == PEM
    assert store.get_public_key("nobody") is None
    with pytest.raises(AuthenticationError):
        store.set_public_key("nobody", PEM)


def test_corrupt_file_raises(path):
    import os

    from scs.errors import SCSError

    os.makedirs(os.path.dirname(path))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("{not json")
    with pytest.raises(SCSError):
        UserStore(path, iterations=FAST)


def test_concurrent_register(path):
    store = UserStore(path, iterations=FAST)
    errors: list[BaseException] = []

    def worker(i: int) -> None:
        try:
            store.register(f"user{i}", PASSWORD)
        except BaseException as exc:  # noqa: BLE001 - collected and asserted below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)  # file is valid JSON, not corrupted
    assert set(data) == {f"user{i}" for i in range(10)}
    reopened = UserStore(path, iterations=FAST)
    for i in range(10):
        reopened.authenticate(f"user{i}", PASSWORD)


def test_concurrent_register_same_name_only_one_wins(path):
    store = UserStore(path, iterations=FAST)
    results: list[str] = []

    def worker() -> None:
        try:
            store.register("alice", PASSWORD)
            results.append("ok")
        except RegistrationError:
            results.append("taken")

    threads = [threading.Thread(target=worker) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("ok") == 1
    assert results.count("taken") == 9
