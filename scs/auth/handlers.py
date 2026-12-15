"""Server-side auth handlers (Karim, PLAN.md task K5 and section 6.1).

Adam's server passes every REGISTER, LOGIN, CERT_LOGIN_START and CERT_LOGIN
message to ``AuthHandlers.handle`` and sends the returned dict back on the
same encrypted channel. The server never needs to know how passwords, tokens
or challenges work.

Replies:

* ``AUTH_OK {username}`` after a registration, ``AUTH_OK {username, token}``
  after a login.
* ``CERT_CHALLENGE {username, challenge}`` after ``CERT_LOGIN_START``.
* ``AUTH_FAIL {reason}`` for every failure.

Certificate login, step by step (all inside the encrypted channel):

1. Client sends ``CERT_LOGIN_START {username}``.
2. Server replies ``CERT_CHALLENGE {username, challenge}`` (32 random bytes,
   base64).
3. Client signs with ``sign_challenge`` and sends
   ``CERT_LOGIN {username, challenge, signature}`` (both base64), echoing the
   challenge so the handler stays stateless per connection.
4. Server consumes the challenge (single use, 60 s TTL), verifies the
   RSA-PSS signature with the public key stored for that user, and issues a
   session token.

Security choices:

* Every login failure (unknown user, wrong password, locked account, no
  public key, bad signature, old challenge, malformed message) gets the same
  ``AUTH_FAIL`` reason, so the reply never tells an attacker which usernames
  exist or which check failed.
* ``CERT_LOGIN_START`` for an unknown user, or a user with no public key,
  still answers with a random challenge that is never stored. The reply looks
  the same as for a real user; the later ``CERT_LOGIN`` simply fails.
* Registration failures do pass the policy message through (for example
  "Password must contain at least one digit"), because the user needs it to
  fix the input. "Username is already taken" cannot be hidden on a sign-up
  form anyway.
* Handlers never raise on bad input from the network: any unexpected field
  type gives ``AUTH_FAIL``, so one bad message cannot crash a server thread.
"""

from __future__ import annotations

import base64
import binascii
import logging
from typing import Any

from scs.auth.cert_auth import ChallengeStore, make_challenge, verify_challenge
from scs.auth.sessions import SessionManager
from scs.auth.userstore import INVALID_CREDENTIALS, UserStore
from scs.crypto.asymmetric import public_key_from_pem
from scs.errors import AuthenticationError, KeyStoreError, RegistrationError
from scs.net.protocol import (
    AUTH_FAIL,
    AUTH_OK,
    CERT_CHALLENGE,
    CERT_LOGIN,
    CERT_LOGIN_START,
    LOGIN,
    REGISTER,
)

log = logging.getLogger(__name__)

# The message types the server should hand to AuthHandlers.handle.
AUTH_MESSAGE_TYPES = frozenset({REGISTER, LOGIN, CERT_LOGIN_START, CERT_LOGIN})

# Generic reasons. Login failures all share INVALID_CREDENTIALS from UserStore.
REGISTRATION_FAILED = "Registration failed"
MALFORMED_REQUEST = "Malformed request"

Reply = dict[str, Any]


class AuthHandlers:
    """Turns parsed auth messages into reply dicts, using K2, K3 and K4."""

    def __init__(
        self,
        users: UserStore,
        sessions: SessionManager,
        challenges: ChallengeStore | None = None,
    ) -> None:
        self.users = users
        self.sessions = sessions
        self.challenges = challenges if challenges is not None else ChallengeStore()

    # ------------------------------------------------------------------ dispatch

    def handle(self, msg: dict) -> Reply:
        """Route one auth message by its type. AUTH_FAIL for any other type."""
        kind = msg.get("type") if isinstance(msg, dict) else None
        if kind == REGISTER:
            return self.handle_register(msg)
        if kind == LOGIN:
            return self.handle_login(msg)
        if kind in (CERT_LOGIN_START, CERT_LOGIN):
            return self.handle_cert_login(msg)
        return _fail(MALFORMED_REQUEST)

    # ------------------------------------------------------------------ handlers

    def handle_register(self, msg: dict) -> Reply:
        """REGISTER {username, password, pub_pem?} -> AUTH_OK {username} or AUTH_FAIL."""
        username = msg.get("username")
        password = msg.get("password")
        pub_pem = msg.get("pub_pem")
        if not isinstance(username, str) or not isinstance(password, str):
            return _fail(MALFORMED_REQUEST)

        pem_bytes: bytes | None = None
        if pub_pem is not None:
            if not isinstance(pub_pem, str):
                return _fail(MALFORMED_REQUEST)
            try:
                pem_bytes = pub_pem.encode("ascii")
                public_key_from_pem(pem_bytes)  # reject junk and private keys up front
            except (UnicodeEncodeError, KeyStoreError):
                return _fail("Invalid public key")

        try:
            self.users.register(username, password, pem_bytes)
        except RegistrationError as exc:
            return _fail(str(exc))
        except (ValueError, TypeError):
            return _fail(REGISTRATION_FAILED)
        log.info("registered %s", username)
        return {"type": AUTH_OK, "username": username}

    def handle_login(self, msg: dict) -> Reply:
        """LOGIN {username, password} -> AUTH_OK {username, token} or AUTH_FAIL."""
        username = msg.get("username")
        password = msg.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            return _fail(INVALID_CREDENTIALS)
        try:
            self.users.authenticate(username, password)
        except AuthenticationError:
            log.info("password login failed for %r", username)
            return _fail(INVALID_CREDENTIALS)
        return self._logged_in(username)

    def handle_cert_login(self, msg: dict) -> Reply:
        """Both steps of certificate login.

        CERT_LOGIN_START {username} -> CERT_CHALLENGE {username, challenge}
        CERT_LOGIN {username, challenge, signature} -> AUTH_OK {username, token} or AUTH_FAIL
        """
        kind = msg.get("type")
        username = msg.get("username")
        if not isinstance(username, str) or not username:
            return _fail(INVALID_CREDENTIALS)

        if kind == CERT_LOGIN_START:
            if self.users.get_public_key(username) is None:
                # Unknown user or no key: same-looking answer, nothing stored.
                challenge = make_challenge()
            else:
                challenge = self.challenges.issue(username)
            return {"type": CERT_CHALLENGE, "username": username, "challenge": _b64e(challenge)}

        if kind != CERT_LOGIN:
            return _fail(MALFORMED_REQUEST)

        challenge = _b64d(msg.get("challenge"))
        signature = _b64d(msg.get("signature"))
        # Consume first, whatever else is wrong, so a challenge is never usable twice.
        fresh = challenge is not None and self.challenges.consume(username, challenge)
        pem = self.users.get_public_key(username)
        if not fresh or signature is None or pem is None:
            log.info("certificate login failed for %r", username)
            return _fail(INVALID_CREDENTIALS)
        try:
            public_key = public_key_from_pem(pem)
        except KeyStoreError:
            return _fail(INVALID_CREDENTIALS)
        if not verify_challenge(public_key, challenge, username, signature):
            log.info("certificate login failed for %r", username)
            return _fail(INVALID_CREDENTIALS)
        return self._logged_in(username)

    # ------------------------------------------------------------------ internals

    def _logged_in(self, username: str) -> Reply:
        token = self.sessions.issue(username)
        log.info("%s logged in", username)
        return {"type": AUTH_OK, "username": username, "token": token}


def _fail(reason: str) -> Reply:
    return {"type": AUTH_FAIL, "reason": reason}


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(value: object) -> bytes | None:
    """Decode a base64 field from the network; None if missing or malformed."""
    if not isinstance(value, str):
        return None
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
