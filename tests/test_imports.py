"""Smoke test: every module in the skeleton imports, so CI has something to run on day 1."""

import importlib

import pytest

MODULES = [
    "scs",
    "scs.__main__",
    "scs.errors",
    "scs.config",
    "scs.crypto.symmetric",
    "scs.crypto.worker",
    "scs.crypto.hashing",
    "scs.crypto.asymmetric",
    "scs.keymgmt.keystore",
    "scs.keymgmt.exchange",
    "scs.keymgmt.certificates",
    "scs.auth.passwords",
    "scs.auth.userstore",
    "scs.auth.sessions",
    "scs.auth.cert_auth",
    "scs.net.framing",
    "scs.net.secure_channel",
    "scs.net.protocol",
    "scs.net.server",
    "scs.net.client",
    "scs.net.chatlog",
]


@pytest.mark.parametrize("name", MODULES)
def test_module_imports(name: str) -> None:
    importlib.import_module(name)


def test_errors_share_base_class() -> None:
    from scs import errors

    for exc in (
        errors.IntegrityError,
        errors.KeyStoreError,
        errors.AuthenticationError,
        errors.RegistrationError,
        errors.ProtocolError,
    ):
        assert issubclass(exc, errors.SCSError)
