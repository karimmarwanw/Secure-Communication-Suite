"""Tests for scs/keymgmt/certificates.py (Youssef)."""

import base64
import json
import time

import pytest

from scs.crypto.asymmetric import fingerprint, public_key_to_pem, sign, verify_signature
from scs.errors import AuthenticationError, IntegrityError
from scs.keymgmt.certificates import issue_certificate, verify_certificate

FIELDS = {"subject", "public_key_pem", "issued_at", "expires_at", "issuer_fp", "signature"}
DAY = 24 * 60 * 60


@pytest.fixture
def ca(rsa_key):
    """The server's key acts as the CA that signs the cards."""
    return rsa_key


@pytest.fixture
def user(other_rsa_key):
    return other_rsa_key


@pytest.fixture
def cert(ca, user):
    return issue_certificate(ca, "sara", user)


# ---------- issuing ----------


def test_cert_has_exactly_the_planned_fields(cert):
    assert set(cert) == FIELDS


def test_cert_holds_the_name_and_the_public_key_only(cert, user):
    assert cert["subject"] == "sara"
    assert cert["public_key_pem"] == public_key_to_pem(user).decode("ascii")
    assert "PRIVATE" not in json.dumps(cert)


def test_issuer_fp_is_the_ca_fingerprint(cert, ca):
    assert cert["issuer_fp"] == fingerprint(ca)


def test_dates_are_whole_seconds_from_now(ca, user):
    before = int(time.time())
    cert = issue_certificate(ca, "sara", user, validity_days=30)
    after = int(time.time())
    assert type(cert["issued_at"]) is int and type(cert["expires_at"]) is int
    assert before <= cert["issued_at"] <= after
    assert cert["expires_at"] - cert["issued_at"] == 30 * DAY


def test_default_validity_is_365_days(cert):
    assert cert["expires_at"] - cert["issued_at"] == 365 * DAY


def test_signature_is_base64_text(cert):
    assert isinstance(cert["signature"], str)
    assert len(base64.b64decode(cert["signature"], validate=True)) == 256  # RSA-2048


def _canonical(body):
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def test_signature_covers_the_canonical_json_of_the_other_fields(cert, ca):
    """Pins the exact signed bytes, so anyone can check a card the same way."""
    body = {k: v for k, v in cert.items() if k != "signature"}
    assert verify_signature(ca, _canonical(body), base64.b64decode(cert["signature"]))


@pytest.mark.parametrize("days", [0, -1, True, 1.5])
def test_issue_refuses_validity_that_is_not_positive(ca, user, days):
    with pytest.raises(ValueError):
        issue_certificate(ca, "sara", user, validity_days=days)


def test_issue_refuses_empty_username(ca, user):
    with pytest.raises(ValueError):
        issue_certificate(ca, "", user)


def test_issue_refuses_a_ca_key_without_the_private_part(ca, user):
    with pytest.raises(ValueError):
        issue_certificate(ca.publickey(), "sara", user)


# ---------- verifying a good card ----------


def test_valid_cert_returns_the_users_public_key(cert, ca, user):
    key = verify_certificate(ca, cert)
    assert key == user.publickey()
    assert not key.has_private()


def test_cert_survives_a_trip_through_json(cert, ca, user):
    """Karim's code will send the card over the network as JSON."""
    copy = json.loads(json.dumps(cert))
    assert verify_certificate(ca, copy) == user.publickey()


def test_field_order_does_not_matter(cert, ca):
    reordered = {k: cert[k] for k in sorted(cert, reverse=True)}
    assert list(reordered) != list(cert)
    verify_certificate(ca, reordered)


def test_non_english_name_works(ca, user):
    cert = issue_certificate(ca, "سارة", user)
    assert verify_certificate(ca, json.loads(json.dumps(cert))) == user.publickey()


# ---------- changed cards → IntegrityError ----------


def _other_value(field, cert, ca):
    return {
        "subject": "attacker",
        "public_key_pem": public_key_to_pem(ca).decode("ascii"),
        "issued_at": cert["issued_at"] - 1,
        "expires_at": cert["expires_at"] + DAY,
        "issuer_fp": "00:" + cert["issuer_fp"][3:],
    }[field]


@pytest.mark.parametrize(
    "field", ["subject", "public_key_pem", "issued_at", "expires_at", "issuer_fp"]
)
def test_changing_any_field_is_detected(cert, ca, field):
    cert[field] = _other_value(field, cert, ca)
    with pytest.raises(IntegrityError):
        verify_certificate(ca, cert)


def test_changed_signature_is_detected(cert, ca):
    sig = bytearray(base64.b64decode(cert["signature"]))
    sig[10] ^= 0x01
    cert["signature"] = base64.b64encode(bytes(sig)).decode("ascii")
    with pytest.raises(IntegrityError):
        verify_certificate(ca, cert)


def test_signature_that_is_not_base64_is_refused(cert, ca):
    cert["signature"] = "not base64 !!!"
    with pytest.raises(IntegrityError):
        verify_certificate(ca, cert)


def test_card_from_a_different_ca_is_refused(cert, user):
    with pytest.raises(IntegrityError, match="not issued by this CA"):
        verify_certificate(user, cert)


def test_card_signed_by_the_user_itself_is_refused(ca, user):
    """A user can't make their own card: only the CA's signature counts."""
    fake = issue_certificate(user, "sara", user)
    with pytest.raises(IntegrityError):
        verify_certificate(ca, fake)


def test_missing_field_is_refused(cert, ca):
    del cert["issuer_fp"]
    with pytest.raises(IntegrityError):
        verify_certificate(ca, cert)


def test_extra_field_is_refused(cert, ca):
    cert["role"] = "admin"
    with pytest.raises(IntegrityError):
        verify_certificate(ca, cert)


@pytest.mark.parametrize(
    "field, value",
    [
        ("issued_at", "1700000000"),
        ("expires_at", None),
        ("expires_at", True),
        ("expires_at", 1.5),
        ("subject", 7),
        ("public_key_pem", b"bytes"),
        ("signature", ["list"]),
    ],
)
def test_wrong_types_are_refused(cert, ca, field, value):
    cert[field] = value
    with pytest.raises(IntegrityError):
        verify_certificate(ca, cert)


@pytest.mark.parametrize("not_a_dict", [None, "cert", 42, ["subject"]])
def test_something_that_is_not_a_card_is_refused(ca, not_a_dict):
    with pytest.raises(IntegrityError):
        verify_certificate(ca, not_a_dict)


@pytest.mark.parametrize("bad_pem", ["not a key", "مفتاح"])
def test_signed_card_holding_a_broken_key_is_refused(cert, ca, bad_pem):
    """Even if the CA signed it, a card whose key can't be read is useless."""
    cert["public_key_pem"] = bad_pem
    body = {k: v for k, v in cert.items() if k != "signature"}
    cert["signature"] = base64.b64encode(sign(ca, _canonical(body))).decode("ascii")
    with pytest.raises(IntegrityError):
        verify_certificate(ca, cert)


# ---------- expiry → AuthenticationError ----------


def test_cert_works_one_second_before_it_expires(cert, ca):
    verify_certificate(ca, cert, now=cert["expires_at"] - 1)


@pytest.mark.parametrize("late", [0, 1, 400 * DAY])
def test_expired_cert_is_refused(cert, ca, late):
    with pytest.raises(AuthenticationError):
        verify_certificate(ca, cert, now=cert["expires_at"] + late)


def test_extending_an_expired_card_is_caught_as_tampering(cert, ca):
    """The signature is checked before the date, so a changed date never helps."""
    later = cert["expires_at"] + 10
    cert["expires_at"] += 100 * DAY
    with pytest.raises(IntegrityError):
        verify_certificate(ca, cert, now=later)


def test_changed_card_is_reported_as_changed_even_when_expired(cert, ca):
    cert["subject"] = "attacker"
    with pytest.raises(IntegrityError):
        verify_certificate(ca, cert, now=cert["expires_at"] + DAY)


def test_now_defaults_to_the_real_clock(ca, user):
    fresh = issue_certificate(ca, "sara", user, validity_days=1)
    verify_certificate(ca, fresh)
