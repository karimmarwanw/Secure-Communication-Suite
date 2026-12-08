"""JSON user database with lockout (Karim, PLAN.md section 4.6).

Each user record holds a PBKDF2 hash from ``scs.auth.passwords``, never the
password itself. Failed logins are counted per user, and after
``MAX_FAILED_LOGINS`` in a row the account is locked for ``LOCKOUT_SECONDS``.
Every change is written to a temporary file first and then moved over the real
file with ``os.replace``, so a crash never leaves a half-written ``users.json``.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
from datetime import UTC, datetime
from typing import Any

from scs.auth.passwords import check_password_policy, hash_password, verify_password
from scs.config import LOCKOUT_SECONDS, MAX_FAILED_LOGINS, PBKDF2_ITERATIONS
from scs.errors import AuthenticationError, RegistrationError, SCSError

USERNAME_PATTERN = re.compile(r"[A-Za-z0-9_]{3,32}")

# One message for every login failure (unknown user, wrong password, locked
# account), so a login attempt does not tell an attacker which usernames exist.
INVALID_CREDENTIALS = "Invalid username or password"


class UserStore:
    """JSON file (data/users.json): {username: {"password_hash", "created_at",
    "failed_attempts", "locked_until", "public_key_pem" | None}}.
    Thread-safe (threading.Lock), atomic writes (write temp file then os.replace)."""

    def __init__(
        self, path: str = "data/users.json", *, iterations: int = PBKDF2_ITERATIONS
    ) -> None:
        """Load the user file (empty store if missing).

        ``iterations`` is the PBKDF2 cost for new hashes; tests pass a lower value
        to stay fast. Existing hashes keep the cost they were stored with.
        """
        self._path = path
        self._iterations = iterations
        self._lock = threading.Lock()
        self._dummy_hash: str | None = None
        self._users: dict[str, dict[str, Any]] = self._load()

    # ------------------------------------------------------------------ public API

    def register(self, username: str, password: str, public_key_pem: bytes | None = None) -> None:
        """Add a user. RegistrationError if taken, bad username (3-32 chars, [A-Za-z0-9_])
        or weak password."""
        if not _valid_username(username):
            raise RegistrationError(
                "Username must be 3-32 characters of letters, digits or underscore"
            )
        check_password_policy(password)
        pem_text = _pem_to_text(public_key_pem) if public_key_pem is not None else None

        # Hash before taking the lock: PBKDF2 is slow on purpose and should not
        # block other threads.
        password_hash = hash_password(password, iterations=self._iterations)

        with self._lock:
            if username in self._users:
                raise RegistrationError("Username is already taken")
            self._users[username] = {
                "password_hash": password_hash,
                "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
                "failed_attempts": 0,
                "locked_until": None,
                "public_key_pem": pem_text,
            }
            try:
                self._save()
            except BaseException:
                del self._users[username]
                raise

    def authenticate(self, username: str, password: str) -> None:
        """AuthenticationError on any failure, same message for unknown user and wrong password.
        Counts failures and locks after MAX_FAILED_LOGINS for LOCKOUT_SECONDS."""
        with self._lock:
            record = self._users.get(username) if isinstance(username, str) else None
            stored_hash = record["password_hash"] if record is not None else None

        if stored_hash is None:
            # Unknown user: still spend the same PBKDF2 time, so response timing
            # does not reveal whether the username exists.
            verify_password(password if isinstance(password, str) else "", self._get_dummy_hash())
            raise AuthenticationError(INVALID_CREDENTIALS)

        # Always hash, even for a locked account, so a locked account answers
        # just as slowly as any other failed login.
        ok = verify_password(password, stored_hash)

        with self._lock:
            record = self._users.get(username)
            if record is None:  # removed while we were hashing
                raise AuthenticationError(INVALID_CREDENTIALS)
            now = time.time()
            if self._is_locked(record, now):
                # Locked: refuse even the right password, with the generic message
                # so the reply does not reveal that the account exists.
                raise AuthenticationError(INVALID_CREDENTIALS)
            if record["locked_until"] is not None:
                # The lock has expired: start counting again from zero.
                record["locked_until"] = None
                record["failed_attempts"] = 0

            if ok:
                if record["failed_attempts"]:
                    record["failed_attempts"] = 0
                    self._save()
                return

            record["failed_attempts"] += 1
            if record["failed_attempts"] >= MAX_FAILED_LOGINS:
                record["locked_until"] = now + LOCKOUT_SECONDS
            self._save()
        raise AuthenticationError(INVALID_CREDENTIALS)

    def set_public_key(self, username: str, public_key_pem: bytes) -> None:
        """Store the user's public key PEM."""
        pem_text = _pem_to_text(public_key_pem)
        with self._lock:
            record = self._users.get(username)
            if record is None:
                raise AuthenticationError("Unknown user")
            old = record["public_key_pem"]
            record["public_key_pem"] = pem_text
            try:
                self._save()
            except BaseException:
                record["public_key_pem"] = old
                raise

    def get_public_key(self, username: str) -> bytes | None:
        """Return the user's public key PEM, or None if not set."""
        with self._lock:
            record = self._users.get(username)
            if record is None or record["public_key_pem"] is None:
                return None
            return record["public_key_pem"].encode("ascii")

    def exists(self, username: str) -> bool:
        """True if the username is registered."""
        with self._lock:
            return username in self._users

    # ------------------------------------------------------------------ internals

    @staticmethod
    def _is_locked(record: dict[str, Any], now: float) -> bool:
        locked_until = record["locked_until"]
        return locked_until is not None and now < locked_until

    def _get_dummy_hash(self) -> str:
        if self._dummy_hash is None:
            self._dummy_hash = hash_password("dummy-password-0", iterations=self._iterations)
        return self._dummy_hash

    def _load(self) -> dict[str, dict[str, Any]]:
        try:
            with open(self._path, encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            raise SCSError(f"Cannot read user store {self._path!r}: {exc}") from exc
        if not isinstance(data, dict):
            raise SCSError(f"User store {self._path!r} is not a JSON object")
        return data

    def _save(self) -> None:
        """Write all users atomically. Caller must hold self._lock."""
        directory = os.path.dirname(os.path.abspath(self._path))
        os.makedirs(directory, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".users-", suffix=".tmp", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self._users, fh, indent=2, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, self._path)
        except BaseException:
            try:
                os.unlink(tmp_path)
            except FileNotFoundError:
                pass
            raise


def _valid_username(username: object) -> bool:
    return isinstance(username, str) and USERNAME_PATTERN.fullmatch(username) is not None


def _pem_to_text(public_key_pem: bytes) -> str:
    if not isinstance(public_key_pem, bytes | bytearray):
        raise TypeError("public_key_pem must be bytes")
    try:
        return bytes(public_key_pem).decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("public_key_pem must be ASCII PEM text") from exc
