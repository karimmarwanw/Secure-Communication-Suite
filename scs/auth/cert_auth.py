"""RSA challenge-response login (Karim, PLAN.md section 4.6).

Flow (PLAN.md section 6), all inside the encrypted channel:

1. Client sends ``CERT_LOGIN_START {username}``.
2. Server calls ``ChallengeStore.issue(username)`` and sends the 32 random
   bytes back in ``CERT_CHALLENGE``.
3. Client calls ``sign_challenge(private_key, challenge, username)`` and sends
   the signature in ``CERT_LOGIN``.
4. Server calls ``ChallengeStore.consume(username, challenge)`` and then
   ``verify_challenge(public_key, challenge, username, signature)`` with the
   public key stored for that user.

Security choices:

* The challenge is 32 bytes from ``secrets.token_bytes`` (the OS CSPRNG), so
  an attacker cannot predict it or pre-compute a signature.
* The signed message is ``b"SCS-LOGIN|" + username + b"|" + challenge``. The
  ``SCS-LOGIN`` prefix binds the purpose, so a signature made for login cannot
  be reused anywhere else that the same key signs (for example the handshake),
  and the username binds the signature to one account.
* The challenge always has exactly ``CHALLENGE_BYTES`` bytes and is placed
  last, so the message splits in only one way even if a username contains
  ``|``.
* Signatures use Youssef's ``sign`` / ``verify_signature`` (RSA-PSS with
  SHA-256), so the private key never leaves the client and nothing secret
  crosses the network.
* The server keeps each challenge only once: ``consume`` removes it on the
  first attempt, right or wrong, and a challenge dies after
  ``CHALLENGE_TTL_SECONDS``. A recorded ``CERT_LOGIN`` therefore cannot be
  replayed.
"""

from __future__ import annotations

import hmac
import secrets
import threading
import time
from dataclasses import dataclass

from Crypto.PublicKey.RSA import RsaKey

from scs.crypto.asymmetric import sign, verify_signature

CHALLENGE_BYTES = 32
CHALLENGE_TTL_SECONDS = 60
LOGIN_PREFIX = b"SCS-LOGIN|"


def make_challenge() -> bytes:
    """Return 32 random bytes."""
    return secrets.token_bytes(CHALLENGE_BYTES)


def _login_message(challenge: bytes, username: str) -> bytes:
    """Build the exact bytes that are signed: b"SCS-LOGIN|" + username + b"|" + challenge."""
    if not isinstance(username, str) or not username:
        raise ValueError("username must be a non-empty string")
    if not isinstance(challenge, bytes) or len(challenge) != CHALLENGE_BYTES:
        raise ValueError(f"challenge must be exactly {CHALLENGE_BYTES} bytes")
    return LOGIN_PREFIX + username.encode("utf-8") + b"|" + challenge


def sign_challenge(private_key: RsaKey, challenge: bytes, username: str) -> bytes:
    """Signs b"SCS-LOGIN|" + username + b"|" + challenge (binds the user and the purpose)."""
    return sign(private_key, _login_message(challenge, username))


def verify_challenge(public_key: RsaKey, challenge: bytes, username: str, signature: bytes) -> bool:
    """True if signature is a valid sign_challenge output for this user and challenge.

    Never raises on bad input: a malformed challenge, username or signature
    gives False, because all of them may come from the network.
    """
    try:
        message = _login_message(challenge, username)
    except ValueError:
        return False
    if not isinstance(signature, bytes) or not signature:
        return False
    return verify_signature(public_key, message, signature)


@dataclass(frozen=True)
class _Pending:
    challenge: bytes
    expires_at: float


class ChallengeStore:
    """Server-side table of outstanding challenges, one per username.

    Each challenge can be used once: ``consume`` removes it whatever the
    result. A new ``issue`` for the same user replaces the old challenge.
    A ``threading.Lock`` guards the table, because the server runs one thread
    per client.
    """

    def __init__(self, *, ttl_seconds: float = CHALLENGE_TTL_SECONDS) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._pending: dict[str, _Pending] = {}

    def issue(self, username: str) -> bytes:
        """Create, remember and return a new challenge for username."""
        if not isinstance(username, str) or not username:
            raise ValueError("username must be a non-empty string")
        challenge = make_challenge()
        now = time.time()
        with self._lock:
            self._drop_expired(now)
            self._pending[username] = _Pending(challenge, now + self._ttl)
        return challenge

    def consume(self, username: str, challenge: bytes) -> bool:
        """True if challenge is the live one issued to username. Always removes it."""
        with self._lock:
            pending = self._pending.pop(username, None)
        if pending is None or time.time() >= pending.expires_at:
            return False
        if not isinstance(challenge, bytes):
            return False
        # Constant-time compare, so timing does not leak how much of a guess matched.
        return hmac.compare_digest(pending.challenge, challenge)

    def pending(self, username: str) -> bytes | None:
        """The live challenge for username, or None. Does not use it up."""
        with self._lock:
            entry = self._pending.get(username)
        if entry is None or time.time() >= entry.expires_at:
            return None
        return entry.challenge

    def _drop_expired(self, now: float) -> None:
        """Remove expired entries so the table cannot grow without bound. Caller holds the lock."""
        for name in [n for n, p in self._pending.items() if now >= p.expires_at]:
            del self._pending[name]
