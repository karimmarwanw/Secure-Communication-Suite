"""Tests for scs/auth/passwords.py (Karim Marwan)."""

from __future__ import annotations

import base64

import pytest

from scs.auth.passwords import check_password_policy, hash_password, verify_password
from scs.config import PBKDF2_ITERATIONS, PBKDF2_SALT_BYTES
from scs.errors import RegistrationError

FAST = 1_000  # low iteration count keeps the suite quick


def test_hash_unique_salts():
    first = hash_password("Secret123", iterations=FAST)
    second = hash_password("Secret123", iterations=FAST)
    assert first != second
    assert first.split("$")[2] != second.split("$")[2]
    assert verify_password("Secret123", first)
    assert verify_password("Secret123", second)


def test_verify_correct_and_wrong():
    stored = hash_password("Secret123", iterations=FAST)
    assert verify_password("Secret123", stored) is True
    assert verify_password("Secret124", stored) is False
    assert verify_password("secret123", stored) is False
    assert verify_password("", stored) is False


def test_hash_format():
    stored = hash_password("Secret123", iterations=FAST)
    algorithm, iterations, salt_b64, hash_b64 = stored.split("$")
    assert algorithm == "pbkdf2_sha256"
    assert int(iterations) == FAST
    assert len(base64.b64decode(salt_b64, validate=True)) == PBKDF2_SALT_BYTES
    assert len(base64.b64decode(hash_b64, validate=True)) == 32
    assert "Secret123" not in stored


def test_default_iterations_from_config():
    stored = hash_password("Secret123")
    assert int(stored.split("$")[1]) == PBKDF2_ITERATIONS >= 600_000


def test_verify_uses_stored_iterations():
    stored = hash_password("Secret123", iterations=2_000)
    assert verify_password("Secret123", stored)
    tampered = stored.replace("$2000$", "$2001$")
    assert not verify_password("Secret123", tampered)


def test_unicode_password():
    stored = hash_password("pässwörd9✓", iterations=FAST)
    assert verify_password("pässwörd9✓", stored)
    assert not verify_password("passwort9✓", stored)


@pytest.mark.parametrize(
    "stored",
    [
        "",
        "garbage",
        "pbkdf2_sha256$1000$abc",
        "md5$1000$c2FsdA==$aGFzaA==",
        "pbkdf2_sha256$abc$c2FsdA==$aGFzaA==",
        "pbkdf2_sha256$0$c2FsdA==$aGFzaA==",
        "pbkdf2_sha256$-5$c2FsdA==$aGFzaA==",
        "pbkdf2_sha256$1000$not base64!$aGFzaA==",
        "pbkdf2_sha256$1000$c2FsdA==$",
        "pbkdf2_sha256$1000$c2FsdA==$aGFzaA==$extra",
    ],
)
def test_verify_rejects_malformed_stored(stored):
    assert verify_password("Secret123", stored) is False


def test_invalid_iterations_rejected():
    with pytest.raises(ValueError):
        hash_password("Secret123", iterations=0)


@pytest.mark.parametrize(
    "password",
    [
        "",
        "abc1",  # too short
        "Abcde12",  # 7 chars
        "abcdefgh",  # no digit
        "12345678",  # no letter
        "!!!!@@@@",  # neither
    ],
)
def test_policy_rejects_weak(password):
    with pytest.raises(RegistrationError):
        check_password_policy(password)


@pytest.mark.parametrize("password", ["abcdefg1", "Secret123", "1234567a", "pass word 9!"])
def test_policy_accepts_strong(password):
    assert check_password_policy(password) is None
