"""Shared pytest fixtures.

RSA key generation is slow, so the keys are created once per test session and reused.

Planned (PLAN.md section 9): Adam's ``running_server`` fixture for the integration/attack tests.
"""

from __future__ import annotations

import pytest
from Crypto.PublicKey import RSA
from Crypto.PublicKey.RSA import RsaKey

from scs.config import RSA_KEY_BITS


@pytest.fixture(scope="session")
def rsa_key() -> RsaKey:
    """The main RSA private key for tests. Public part: ``rsa_key.publickey()``."""
    return RSA.generate(RSA_KEY_BITS)


@pytest.fixture(scope="session")
def other_rsa_key() -> RsaKey:
    """A different RSA private key, for wrong-key and attacker tests."""
    return RSA.generate(RSA_KEY_BITS)
