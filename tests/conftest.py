"""Shared pytest fixtures.

RSA key generation is slow, so the keys are created once per test session and reused.
"""

from __future__ import annotations

import threading

import pytest
from Crypto.PublicKey import RSA
from Crypto.PublicKey.RSA import RsaKey

from scs.auth.sessions import SessionManager
from scs.auth.userstore import UserStore
from scs.config import RSA_KEY_BITS
from scs.keymgmt.keystore import KeyStore
from scs.net.server import ChatServer


@pytest.fixture(scope="session")
def rsa_key() -> RsaKey:
    """The main RSA private key for tests. Public part: ``rsa_key.publickey()``."""
    return RSA.generate(RSA_KEY_BITS)


@pytest.fixture(scope="session")
def other_rsa_key() -> RsaKey:
    """A different RSA private key, for wrong-key and attacker tests."""
    return RSA.generate(RSA_KEY_BITS)


@pytest.fixture
def running_server(tmp_path, rsa_key):
    """A real ChatServer on a random free port, running in a thread. Its key is ``rsa_key``.

    Connect to ``(running_server.host, running_server.port)``. The test can also use
    ``running_server.users`` and ``running_server.sessions``."""
    keystore = KeyStore(str(tmp_path / "server_keys"))
    keystore.save_keypair("server", rsa_key, "server-password-1")
    users = UserStore(str(tmp_path / "users.json"), iterations=1000)  # fast, tests only
    server = ChatServer("127.0.0.1", 0, keystore, users, SessionManager(), "server-password-1")
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    yield server
    server.shutdown()
    thread.join(timeout=5)
    assert not thread.is_alive(), "serve_forever did not stop after shutdown()"
