# Secure Communication Suite — Team Plan

**Course:** CSE461 Cryptography and Security (Ain Shams University, CHEP Fall 2026)
**Project:** Secure Communication Suite: A Cryptography Application in Python
**Deadline:** Friday, December 18, 2026 (one member submits for the whole team)
**Team:** Mohammed Sameh · Youssef Waleed · Karim Marwan · Adam Heshmat

This file is the team's single source of truth. If you change an interface, a date, or a rule, change it here in the same PR.

---

## Table of contents

1. [What we are building](#1-what-we-are-building)
2. [Tech stack and rules](#2-tech-stack-and-rules)
3. [Repository structure](#3-repository-structure)
4. [Shared interfaces (the contract)](#4-shared-interfaces-the-contract)
5. [Tasks per person, with acceptance criteria and tests](#5-tasks-per-person)
6. [Integration flow of the chat app](#6-integration-flow-of-the-chat-app)
7. [Timeline](#7-timeline)
8. [Git workflow](#8-git-workflow)
9. [Testing strategy](#9-testing-strategy)
10. [Report outline (mapped to the spec)](#10-report-outline)
11. [Slides outline](#11-slides-outline)
12. [Submission checklist](#12-submission-checklist)
13. [Spec coverage matrix](#13-spec-coverage-matrix)

---

## 1. What we are building

A Python application where users register, log in, and chat with each other through a server. Every message is protected end to end of the TCP link by the six modules the spec asks for:

| Spec module | Our implementation | Owner |
|---|---|---|
| Block Cipher Module | AES-256-GCM (authenticated encryption) + threaded `EncryptionWorker` | Mohammed |
| Hashing Module | SHA-256 digests + HMAC-SHA256 | Mohammed |
| Public Key Cryptosystem Module | RSA-2048/3072, OAEP (SHA-256) encryption, PSS (SHA-256) signatures | Youssef |
| Key Management Module | Key generation, password-protected PEM storage, hybrid key exchange, key rotation, mini certificates | Youssef |
| Authentication Module | PBKDF2-HMAC-SHA256 password login + certificate (RSA challenge-response) login + session tokens | Karim Marwan |
| Internet Services Security Module | Encrypted client/server chat over TCP sockets (Adam), CLI and demo (Karim), encrypted chat log at rest (Mohammed) | Adam (lead), Karim, Mohammed |

The six user stories from the spec map directly to these features (see [section 13](#13-spec-coverage-matrix)).

**Data in transit:** every frame after the handshake is AES-GCM encrypted with a session key exchanged via RSA-OAEP.
**Data at rest:** private keys are stored as password-encrypted PEM files, passwords are stored only as salted PBKDF2 hashes, and chat history is stored AES-GCM encrypted.

---

## 2. Tech stack and rules

| Item | Choice |
|---|---|
| Python | 3.11 or newer (everyone on the same minor version) |
| Crypto library | `pycryptodome` (import name `Crypto`, as in the spec skeleton) |
| Password hashing | `hashlib.pbkdf2_hmac` (stdlib), 600,000 iterations, 16-byte salt |
| Tests | `pytest`, `pytest-cov` |
| Formatting / lint | `black`, `ruff` (run before every PR) |
| Networking | stdlib `socket`, `threading`, `queue`, `json` |
| UI | CLI (`argparse` + a simple input loop). A Tkinter GUI is a stretch goal only. |

`requirements.txt`:

```
pycryptodome>=3.20
pytest>=8.0
pytest-cov>=5.0
black>=24.0
ruff>=0.5
```

**Hard rules for everyone**

1. Never write our own crypto primitives. We call pycryptodome; our work is using it correctly.
2. Never reuse a nonce with the same key. Every `encrypt` call creates a new random nonce.
3. Use `secrets` or `Crypto.Random.get_random_bytes` for anything random. Never `random`.
4. Compare MACs, tags, and hashes with `hmac.compare_digest`, never `==`.
5. Never log or print keys, passwords, or plaintext session keys (the demo `--verbose` flag may print *ciphertext* and *fingerprints* only).
6. Never commit anything under `data/` (keys, user store, logs). It is in `.gitignore`.
7. Functions raise the shared exceptions in `scs/errors.py`; they do not return `None` to signal failure (except the explicitly documented `verify_*` functions that return `bool`).
8. Every public function has type hints and a docstring.

> **Note on the spec skeleton.** The skeleton's `EncryptionWorker` creates one `AES.new(key, AES.MODE_EAX)` object and reuses it for every message. pycryptodome refuses a second `encrypt_and_digest` on the same object, and reusing a nonce would be insecure anyway. Our version creates a new cipher (and nonce) per message and also returns the nonce. Mention this in the report: it is a good "critical evaluation" point.

---

## 3. Repository structure

```
secure-comm-suite/
├── README.md                      # how to install, run, and test (Karim)
├── PLAN.md                        # this file
├── requirements.txt
├── pyproject.toml                 # pytest, black, ruff config
├── .gitignore                     # data/, __pycache__/, .venv/, *.pem, .coverage, htmlcov/
├── .github/
│   ├── CODEOWNERS                 # who must review which folder
│   ├── pull_request_template.md
│   └── workflows/tests.yml        # runs ruff + pytest on every PR
│
├── scs/                           # "secure communication suite" package
│   ├── __init__.py
│   ├── __main__.py                # `python -m scs server|client|keygen ...`  (Karim)
│   ├── errors.py                  # shared exceptions (Day 1, everyone)
│   ├── config.py                  # shared constants (Day 1, everyone)
│   │
│   ├── crypto/                    # Phase 2 — Mohammed + Youssef
│   │   ├── __init__.py
│   │   ├── symmetric.py           # AES-GCM / EAX                    (Mohammed)
│   │   ├── worker.py              # threaded EncryptionWorker         (Mohammed)
│   │   ├── hashing.py             # SHA-256, HMAC                     (Mohammed)
│   │   └── asymmetric.py          # RSA keygen, OAEP, PSS             (Youssef)
│   │
│   ├── keymgmt/                   # Phase 3 — Youssef
│   │   ├── __init__.py
│   │   ├── keystore.py            # password-protected PEM storage, rotation
│   │   ├── exchange.py            # hybrid key exchange (RSA wraps AES key)
│   │   └── certificates.py        # mini certificates signed by the server CA key
│   │
│   ├── auth/                      # Phase 3 — Karim Marwan
│   │   ├── __init__.py
│   │   ├── passwords.py           # PBKDF2 hashing / verification
│   │   ├── userstore.py           # JSON user database
│   │   ├── sessions.py            # session tokens
│   │   └── cert_auth.py           # RSA challenge-response login
│   │
│   └── net/                       # Phase 4 — Adam
│       ├── __init__.py
│       ├── framing.py             # length-prefixed JSON frames over TCP
│       ├── secure_channel.py      # AES-GCM channel with sequence numbers
│       ├── protocol.py            # message types and handshake logic
│       ├── server.py              # multi-client chat server
│       ├── client.py              # chat client
│       └── chatlog.py             # encrypted chat history at rest  (Mohammed)
│
├── tests/
│   ├── conftest.py                # shared fixtures (tmp dirs, RSA keys generated once per session)
│   ├── test_symmetric.py          # Mohammed
│   ├── test_worker.py             # Mohammed
│   ├── test_hashing.py            # Mohammed
│   ├── test_asymmetric.py         # Youssef
│   ├── test_keystore.py           # Youssef
│   ├── test_exchange.py           # Youssef
│   ├── test_certificates.py       # Youssef
│   ├── test_passwords.py          # Karim Marwan
│   ├── test_userstore.py          # Karim Marwan
│   ├── test_sessions.py           # Karim Marwan
│   ├── test_cert_auth.py          # Karim Marwan
│   ├── test_framing.py            # Adam
│   ├── test_secure_channel.py     # Adam
│   ├── test_chatlog.py            # Mohammed
│   ├── test_cli.py                # Karim
│   └── integration/
│       ├── test_handshake.py      # Adam
│       ├── test_chat_e2e.py       # Adam
│       └── test_attacks.py        # shared: each owner adds the attacks on their module (section 9)
│
├── scripts/
│   └── benchmark.py               # performance numbers for the report (Mohammed)
│
├── docs/
│   ├── design.md                  # Phase 1 design doc (Youssef edits, everyone writes their module part)
│   ├── meetings.md                # meeting minutes (Youssef)
│   ├── diagrams/                  # architecture.png, handshake-sequence.png, ...
│   ├── test-results/              # pytest + coverage output pasted for the report
│   ├── report/
│   │   ├── sections/              # one .md per person, merged by Adam
│   │   ├── Report.docx
│   │   └── Report.pdf
│   └── slides/
│       ├── Presentation.pptx      # Mohammed merges
│       └── qa.md                  # likely questions + answers (Karim collects)
│
└── data/                          # created at runtime, NEVER committed
    ├── keys/                      # *.pem (encrypted private keys), *.pub.pem
    ├── users.json
    ├── known_hosts.json
    └── logs/                      # encrypted chat logs
```

---

## 4. Shared interfaces (the contract)

These signatures are agreed on Day 1 and committed as **stubs** (bodies raise `NotImplementedError`) so everyone can import them immediately. After Day 1, a signature can only change through a PR approved by the module owner **and** Adam (integration owner).

All binary values are `bytes`. Keys are pycryptodome `RsaKey` objects in memory and PEM `bytes` on disk / on the wire.

### 4.0 Shared files (Day 1, everyone)

**`scs/errors.py`**

```python
class SCSError(Exception):
    """Base class for all errors in the suite."""

class IntegrityError(SCSError):
    """Ciphertext, tag, MAC, hash, or signature did not verify."""

class KeyStoreError(SCSError):
    """Key file missing, corrupt, or wrong password."""

class AuthenticationError(SCSError):
    """Bad credentials, unknown user, locked account, or invalid token."""

class RegistrationError(SCSError):
    """Username taken or password does not meet the policy."""

class ProtocolError(SCSError):
    """Malformed frame, unexpected message type, replay, or bad handshake."""
```

**`scs/config.py`**

```python
AES_KEY_BYTES = 32            # AES-256
GCM_NONCE_BYTES = 12
GCM_TAG_BYTES = 16
RSA_KEY_BITS = 2048           # 3072 allowed; tests use 2048 for speed
PBKDF2_ITERATIONS = 600_000
PBKDF2_SALT_BYTES = 16
SESSION_TOKEN_TTL_SECONDS = 3600
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 300
MAX_FRAME_BYTES = 1_048_576   # 1 MiB
REKEY_AFTER_MESSAGES = 1000
CERT_VALIDITY_DAYS = 365
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5050
DATA_DIR = "data"
```

### 4.1 Block cipher — `scs/crypto/symmetric.py` (Mohammed)

```python
from dataclasses import dataclass

@dataclass(frozen=True)
class EncryptedBlob:
    nonce: bytes        # 12 bytes for GCM (16 for EAX)
    ciphertext: bytes
    tag: bytes          # 16 bytes
    mode: str = "GCM"   # "GCM" or "EAX"

    def to_dict(self) -> dict[str, str]: ...          # base64 fields, for JSON
    @classmethod
    def from_dict(cls, d: dict[str, str]) -> "EncryptedBlob": ...

def generate_key(size: int = 32) -> bytes:
    """Random AES key. size must be 16, 24, or 32, else ValueError."""

def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"", mode: str = "GCM") -> EncryptedBlob:
    """Encrypt with a fresh random nonce. aad is authenticated but not encrypted."""

def decrypt(key: bytes, blob: EncryptedBlob, aad: bytes = b"") -> bytes:
    """Decrypt and verify the tag. Raises IntegrityError if anything was altered
    (ciphertext, tag, nonce, aad) or the key is wrong."""

def encrypt_file(key: bytes, in_path: str, out_path: str) -> None:
    """Encrypt a file at rest. Output format: JSON of EncryptedBlob.to_dict()."""

def decrypt_file(key: bytes, in_path: str, out_path: str) -> None:
    """Reverse of encrypt_file. Raises IntegrityError on tampering."""
```

### 4.2 Threaded worker — `scs/crypto/worker.py` (Mohammed)

```python
import queue, threading

class EncryptionWorker(threading.Thread):
    """Spec skeleton, fixed: new nonce per message.
    Reads bytes from plaintext_queue; None is the stop signal.
    Puts EncryptedBlob objects on ciphertext_queue, in the same order."""

    def __init__(self, plaintext_queue: queue.Queue, ciphertext_queue: queue.Queue,
                 key: bytes | None = None, aad: bytes = b""):
        ...  # key defaults to generate_key(); store as self.key

    def run(self) -> None: ...

class DecryptionWorker(threading.Thread):
    """Mirror of EncryptionWorker. Puts plaintext bytes, or an IntegrityError
    instance (not raised) if a blob fails verification."""

    def __init__(self, ciphertext_queue: queue.Queue, plaintext_queue: queue.Queue,
                 key: bytes, aad: bytes = b""): ...

    def run(self) -> None: ...
```

### 4.3 Hashing — `scs/crypto/hashing.py` (Mohammed)

```python
def sha256(data: bytes) -> bytes:               # 32-byte digest
def sha256_hex(data: bytes) -> str:             # 64 hex chars
def sha256_file(path: str, chunk_size: int = 65536) -> str:   # hex digest, streamed
def verify_sha256(data: bytes, expected_hex: str) -> bool:    # constant-time compare

def hmac_sha256(key: bytes, data: bytes) -> bytes:            # 32-byte tag
def verify_hmac(key: bytes, data: bytes, tag: bytes) -> bool: # constant-time compare
```

### 4.4 Public key — `scs/crypto/asymmetric.py` (Youssef)

```python
from Crypto.PublicKey.RSA import RsaKey

def generate_rsa_keypair(bits: int = 2048) -> RsaKey:
    """Returns the private key; public part is key.publickey(). bits >= 2048."""

def rsa_encrypt(public_key: RsaKey, data: bytes) -> bytes:
    """RSA-OAEP with SHA-256. Max data length for 2048-bit key = 190 bytes;
    longer input raises ValueError (use hybrid encryption for long data)."""

def rsa_decrypt(private_key: RsaKey, ciphertext: bytes) -> bytes:
    """Raises IntegrityError on wrong key or corrupted ciphertext."""

def sign(private_key: RsaKey, data: bytes) -> bytes:
    """RSA-PSS with SHA-256 over data."""

def verify_signature(public_key: RsaKey, data: bytes, signature: bytes) -> bool:
    """True if valid, False otherwise. Never raises on a bad signature."""

def public_key_to_pem(public_key: RsaKey) -> bytes:
def public_key_from_pem(pem: bytes) -> RsaKey:      # raises KeyStoreError if invalid

def fingerprint(public_key: RsaKey) -> str:
    """SHA-256 of the DER public key, as 'AB:CD:...' (first 16 bytes) for display."""

# hybrid_encrypt / hybrid_decrypt live in this file but are written by Mohammed (task M6),
# because they are mostly AES code on top of Youssef's rsa_encrypt.
def hybrid_encrypt(public_key: RsaKey, plaintext: bytes) -> dict[str, str]:
    """Encrypt arbitrary-length data: new AES key, AES-GCM the data, RSA-OAEP the key.
    Returns {"wrapped_key","nonce","ciphertext","tag"} base64."""

def hybrid_decrypt(private_key: RsaKey, envelope: dict[str, str]) -> bytes:
```

### 4.5 Key management — `scs/keymgmt/` (Youssef)

**`keystore.py`**

```python
class KeyStore:
    """Stores keys under base_dir (default data/keys).
    Private keys: PKCS#8 PEM, passphrase-protected ('scryptAndAES256-CBC').
    Public keys: plain PEM. File names: <name>.pem and <name>.pub.pem."""

    def __init__(self, base_dir: str = "data/keys"): ...

    def save_keypair(self, name: str, private_key: RsaKey, password: str) -> None:
    def load_private_key(self, name: str, password: str) -> RsaKey:   # KeyStoreError on wrong password
    def load_public_key(self, name: str) -> RsaKey:
    def exists(self, name: str) -> bool:
    def get_or_create(self, name: str, password: str, bits: int = 2048) -> RsaKey:

    def rotate_keypair(self, name: str, password: str, bits: int = 2048) -> RsaKey:
        """Generate a new key pair, move old files to archive/<name>.<UTC timestamp>.pem,
        save the new pair, and return the new private key."""

    def list_versions(self, name: str) -> list[str]:   # archived versions, newest first

class KnownHosts:
    """Trust-on-first-use pinning of server public key fingerprints (data/known_hosts.json)."""
    def __init__(self, path: str = "data/known_hosts.json"): ...
    def check(self, host: str, port: int, fp: str) -> str:   # "new" | "match" | "mismatch"
    def remember(self, host: str, port: int, fp: str) -> None:
```

**`exchange.py`** (hybrid key exchange used by the handshake)

```python
def create_session_key() -> bytes:                                   # 32 random bytes
def wrap_session_key(server_public_key: RsaKey, session_key: bytes) -> bytes:     # RSA-OAEP
def unwrap_session_key(server_private_key: RsaKey, wrapped: bytes) -> bytes:      # IntegrityError if bad

def derive_channel_keys(session_key: bytes, client_nonce: bytes, server_nonce: bytes) -> tuple[bytes, bytes]:
    """HKDF-SHA256 (Crypto.Protocol.KDF.HKDF) -> (client_to_server_key, server_to_client_key),
    32 bytes each. Separate keys per direction prevent reflection attacks."""
```

**`certificates.py`** (simple, JSON-based, not X.509)

```python
def issue_certificate(ca_private_key: RsaKey, username: str, user_public_key: RsaKey,
                      validity_days: int = 365) -> dict:
    """Returns {"subject","public_key_pem","issued_at","expires_at","issuer_fp","signature"}.
    signature = PSS over the canonical JSON of every other field (sorted keys)."""

def verify_certificate(ca_public_key: RsaKey, cert: dict, now: float | None = None) -> RsaKey:
    """Checks signature and expiry; returns the subject's public key.
    Raises IntegrityError (bad signature) or AuthenticationError (expired)."""
```

### 4.6 Authentication — `scs/auth/` (Karim Marwan)

**`passwords.py`**

```python
def hash_password(password: str, iterations: int = 600_000) -> str:
    """Returns 'pbkdf2_sha256$<iterations>$<salt_b64>$<hash_b64>' with a new 16-byte salt."""

def verify_password(password: str, stored: str) -> bool:
    """Recomputes with the stored salt/iterations; constant-time compare."""

def check_password_policy(password: str) -> None:
    """Raises RegistrationError unless: >= 8 chars, has a letter and a digit."""
```

**`userstore.py`**

```python
class UserStore:
    """JSON file (data/users.json): {username: {"password_hash", "created_at",
    "failed_attempts", "locked_until", "public_key_pem" | None}}.
    Thread-safe (threading.Lock), atomic writes (write temp file then os.replace)."""

    def __init__(self, path: str = "data/users.json"): ...
    def register(self, username: str, password: str, public_key_pem: bytes | None = None) -> None:
        # RegistrationError if taken / bad username (3-32 chars, [A-Za-z0-9_]) / weak password
    def authenticate(self, username: str, password: str) -> None:
        # AuthenticationError on any failure, same message for unknown user and wrong password;
        # counts failures and locks after MAX_FAILED_LOGINS for LOCKOUT_SECONDS
    def set_public_key(self, username: str, public_key_pem: bytes) -> None:
    def get_public_key(self, username: str) -> bytes | None:
    def exists(self, username: str) -> bool:
```

**`sessions.py`**

```python
class SessionManager:
    """In-memory tokens: secrets.token_urlsafe(32), expire after SESSION_TOKEN_TTL_SECONDS."""
    def issue(self, username: str) -> str:
    def validate(self, token: str) -> str:      # returns username; AuthenticationError if invalid/expired
    def revoke(self, token: str) -> None:
```

**`cert_auth.py`** (certificate-based login, built on Youssef's interface)

```python
def make_challenge() -> bytes:                              # 32 random bytes
def sign_challenge(private_key: RsaKey, challenge: bytes, username: str) -> bytes:
    """Signs b"SCS-LOGIN|" + username + b"|" + challenge (binds the user and the purpose)."""
def verify_challenge(public_key: RsaKey, challenge: bytes, username: str, signature: bytes) -> bool:
```

### 4.7 Internet services — `scs/net/` (Adam)

**`framing.py`**

```python
def send_frame(sock: socket.socket, obj: dict) -> None:
    """4-byte big-endian length + UTF-8 JSON. Binary values must already be base64 strings."""
def recv_frame(sock: socket.socket) -> dict:
    """Reads exactly one frame. ProtocolError if > MAX_FRAME_BYTES or not valid JSON.
    ConnectionError if the peer closed."""
```

**`secure_channel.py`**

```python
class SecureChannel:
    """Wraps a socket after the handshake. Every frame:
    {"type":"ENC","seq":n,"nonce":..,"ct":..,"tag":..}
    AAD = b"SCS1|" + direction + b"|" + str(seq). Receiver requires seq == last_seq + 1
    (rejects replays, drops, and reordering with ProtocolError)."""

    def __init__(self, sock, send_key: bytes, recv_key: bytes, is_server: bool): ...
    def send(self, msg: dict) -> None:      # JSON-encodes msg, encrypts with symmetric.encrypt
    def recv(self) -> dict:                 # IntegrityError / ProtocolError on any problem
    def rekey(self) -> None:                # new keys for both directions, see REKEY in section 6.1
    def close(self) -> None:
```

**`protocol.py`** — message types (see section 6 for order)

```python
HELLO, KEY_EXCHANGE, KEY_ACK                          # plaintext handshake
REGISTER, LOGIN, CERT_LOGIN_START, CERT_CHALLENGE,    # encrypted from here on
CERT_LOGIN, AUTH_OK, AUTH_FAIL,
CHAT, BROADCAST, USERS, REKEY, LOGOUT, ERROR

def client_handshake(sock, known_hosts: KnownHosts, host: str, port: int) -> SecureChannel:
def server_handshake(sock, server_private_key: RsaKey) -> SecureChannel:
```

**`server.py` / `client.py`** (Adam) and **`chatlog.py`** (Mohammed)

```python
class ChatServer:
    def __init__(self, host: str, port: int, keystore: KeyStore, users: UserStore,
                 sessions: SessionManager, key_password: str): ...
    def serve_forever(self) -> None:        # one thread per client
    def shutdown(self) -> None:

class ChatClient:
    def __init__(self, host: str, port: int, *, known_hosts: KnownHosts | None = None): ...
    def connect(self) -> None:              # runs client_handshake
    def register(self, username: str, password: str, public_key: RsaKey | None = None) -> None:
    def login(self, username: str, password: str) -> str:            # returns token
    def login_with_certificate(self, username: str, private_key: RsaKey) -> str:
    def send_chat(self, text: str, to: str | None = None) -> None:   # None = broadcast
    def request_users(self) -> None:        # the USERS answer goes to on_message
    def rekey(self) -> None:
    def receive_loop(self, on_message: Callable[[dict], None]) -> None:
    def close(self) -> None:

class EncryptedChatLog:
    """Append-only log; each line is an EncryptedBlob JSON. Key = PBKDF2(user password, log salt)."""
    def __init__(self, path: str, password: str): ...
    def append(self, entry: dict) -> None:
    def read_all(self) -> list[dict]:       # IntegrityError if any line was tampered
```

**CLI (`scs/__main__.py`)** (Karim)

```
python -m scs keygen   --name server                 # create server key pair (asks for password)
python -m scs rotate   --name server                 # rotate server key
python -m scs server   --host 127.0.0.1 --port 5050 [--verbose]
python -m scs client   --host 127.0.0.1 --port 5050 [--verbose] [--tamper]
# inside the client:  /register  /login  /certlogin  /msg <user> <text>  /users  /rekey  /history  /quit
```

`--verbose` prints ciphertext, nonces, tags, fingerprints, and hash checks so the demo shows the crypto happening. `--tamper` flips one bit of the next outgoing ciphertext to demonstrate that the receiver rejects it.

---

## 5. Tasks per person

Each task has a **Definition of Done**: code merged to `main`, tests passing in CI, docstrings, and the person's report section drafted.

### 5.0 Workload balance

The work is split so everyone has about the same effort: one core module, one piece of the integrated app, a share of the attack tests, one documentation job, about a quarter of the report, and 4–5 slides. Hours are rough estimates for a student who knows Python but is new to pycryptodome.

| Person | Core module | Part of the app | Attack tests | Documentation job | Report sections | Slides | Estimate |
|---|---|---|---|---|---|---|---|
| **Mohammed Sameh** | AES-GCM, worker, SHA-256/HMAC | Encrypted chat log at rest, `hybrid_encrypt` | 1, 2, 3, 10 | **Slides owner** (template, merge, timing), benchmark script | 4.1, 4.2, 4.7, P2-Q1, P2-Q3, 6.2, 6.5 | 6, 7, 8, 17 | ~35 h |
| **Youssef Waleed** | RSA, key management, certificates | Server key setup, `keygen` / `rotate` logic | 6, 7, 9 | `docs/design.md` (Phase 1), meeting minutes, references list | 3, 4.3, 4.4, 5.1, P2-Q2, P3-Q1, 6.3, 8 | 3, 4, 9, 10 | ~34 h |
| **Karim Marwan** | Passwords, user store, sessions, certificate login | **CLI** (`__main__.py`), `--verbose` / `--tamper`, auth handlers | 4, 5, 8 | README + user manual, Q&A file, backup demo video, **builds the zip** | 4.5, P3-Q2, P3-Q3, P4-Q2, 6.1, 6.4, 7 | 5, 11, 12, 15 + drives the live demo | ~34 h |
| **Adam Heshmat** | Sockets: framing, secure channel, handshake | Server, client library, rekey, test server fixture | Integration tests (handshake, e2e) | Repo setup, CI, **report owner** (merge, format, Word + PDF), **submits** | Cover, 1, 2, 4.6, P4-Q1, P4-Q3, contribution table | 1, 2, 13, 16, 18 | ~35 h |

Everyone also does the same shared work: Day 1 interface agreement, reviewing one teammate's PRs (section 8.3), the four stand-ups, reading the whole report on Dec 17, and the rehearsal.

### 5.1 Mohammed Sameh — Block cipher, hashing, data at rest, slides

| # | Task | Acceptance criteria | Est. |
|---|---|---|---|
| M1 | `symmetric.py`: `generate_key`, `encrypt`, `decrypt` (GCM default, EAX supported) | Round trip works for empty, 1-byte, and 1 MB inputs. Any change to ciphertext, tag, nonce, or AAD raises `IntegrityError`. Two encryptions of the same plaintext give different nonces and ciphertexts. | 4 h |
| M2 | `EncryptedBlob.to_dict / from_dict` | JSON-serialisable, base64 fields, round trip is lossless. | 1 h |
| M3 | `encrypt_file`, `decrypt_file` | Encrypted file's bytes do not contain the plaintext. Tampered file raises `IntegrityError`. | 2 h |
| M4 | `worker.py`: fixed `EncryptionWorker` + `DecryptionWorker` | 100 messages put in → 100 blobs out, same order, all decrypt. `None` stops the thread (`join(timeout=2)` returns). Bad blob produces an `IntegrityError` item, worker keeps running. | 4 h |
| M5 | `hashing.py`: SHA-256 and HMAC | Matches NIST test vectors (`"abc"` → `ba7816bf…f20015ad`) and RFC 4231 HMAC test cases 1/2. `verify_*` use `hmac.compare_digest`. `sha256_file` streams (works on a 50 MB file without loading it). | 3 h |
| M6 | `hybrid_encrypt / hybrid_decrypt` in `asymmetric.py` (uses Youssef's `rsa_encrypt`) | Works for 10 KB data; wrong private key → `IntegrityError`. | 2 h |
| M7 | `scs/net/chatlog.py`: `EncryptedChatLog` | Log file contains no plaintext; tampered line → `IntegrityError`; wrong password → `IntegrityError`; survives restart. | 3 h |
| M8 | `scripts/benchmark.py` | Prints a table: AES-GCM MB/s at 1 KB / 1 MB / 10 MB, RSA keygen / sign / verify / OAEP times for 2048 and 3072, PBKDF2 time at 100k / 300k / 600k iterations. Youssef turns it into charts. | 2 h |
| M9 | Attack tests 1, 2, 3, 10 (section 9) | Pass in CI. | 3 h |
| M10 | **Slides owner**: template on Dec 7, merge everyone's slides on Dec 17, keep the talk under 15 min | `docs/slides/Presentation.pptx` + PDF copy final by Dec 17 23:59. | 5 h |
| M11 | Report: 4.1, 4.2, 4.7, P2-Q1, P2-Q3, 6.2, 6.5 | GCM diagram and a note on the skeleton nonce-reuse fix included. | 6 h |

**Tests Mohammed writes** (`test_symmetric.py`, `test_worker.py`, `test_hashing.py`, `test_chatlog.py`):
`test_roundtrip_sizes`, `test_wrong_key_fails`, `test_tampered_ciphertext_fails`, `test_tampered_tag_fails`, `test_tampered_aad_fails`, `test_nonce_unique`, `test_invalid_key_size`, `test_eax_mode_roundtrip`, `test_blob_dict_roundtrip`, `test_file_roundtrip`, `test_file_tamper`, `test_worker_order_and_count`, `test_worker_stop_signal`, `test_decryption_worker_reports_tamper`, `test_sha256_nist_vector`, `test_sha256_file_matches_bytes`, `test_hmac_rfc4231`, `test_verify_hmac_rejects_wrong_tag`, `test_hybrid_roundtrip_large`, `test_hybrid_wrong_key`, `test_chatlog_no_plaintext`, `test_chatlog_tamper`, `test_chatlog_wrong_password`, `test_chatlog_persistence`.

### 5.2 Youssef Waleed — Public key, key management, Phase 1 design

| # | Task | Acceptance criteria | Est. |
|---|---|---|---|
| Y1 | `asymmetric.py`: keygen, OAEP encrypt/decrypt, PSS sign/verify | Rejects `bits < 2048`. OAEP round trip works; ciphertext differs each time. Too-long input raises `ValueError`. Decrypt with wrong key raises `IntegrityError`. Signature fails on any change to data or signature, and with a different public key. | 4 h |
| Y2 | PEM helpers + `fingerprint` | PEM round trip gives an equal key. Fingerprint is stable for the same key, different for different keys. | 2 h |
| Y3 | `keystore.py`: `KeyStore` | Private key file is encrypted (file text contains `ENCRYPTED PRIVATE KEY`). Wrong password raises `KeyStoreError`. `rotate_keypair` archives the old key, new key differs, old archived key still loads with the password. | 4 h |
| Y4 | `KnownHosts` TOFU pinning | First connection → `"new"`, same key → `"match"`, changed key → `"mismatch"`. | 2 h |
| Y5 | `exchange.py`: session key wrap/unwrap + `derive_channel_keys` | Unwrap with the right key gives the same 32 bytes. Wrong key raises `IntegrityError`. Both sides derive identical key pairs from the same inputs; the two directions are different. | 3 h |
| Y6 | `certificates.py`: issue / verify mini certificates | Valid cert verifies. Changed subject, key, or date → `IntegrityError`. Expired cert → `AuthenticationError`. | 4 h |
| Y7 | `keygen` and `rotate` logic as functions `cmd_keygen(name, password)` and `cmd_rotate(name, password)` (Karim wires them into the CLI) | Calling `cmd_keygen("server", pw)` creates both files in `data/keys/`. | 1 h |
| Y8 | Attack tests 6, 7, 9 (section 9) | Pass in CI. | 3 h |
| Y9 | `docs/design.md` (Phase 1 deliverable: requirements, architecture diagram, threat model; each owner adds a paragraph on their module) + `docs/meetings.md` minutes | Draft on `main` by Dec 7; minutes after every meeting. | 3 h |
| Y10 | Report: 3, 4.3, 4.4, 5.1, P2-Q2, P3-Q1, 6.3 (charts from Mohammed's benchmark), 8 (references, IEEE style) | Hybrid key-exchange diagram included; every reference cited in the text. | 8 h |

**Tests Youssef writes** (`test_asymmetric.py`, `test_keystore.py`, `test_exchange.py`, `test_certificates.py`):
`test_keygen_min_bits`, `test_oaep_roundtrip`, `test_oaep_randomized`, `test_oaep_too_long`, `test_oaep_wrong_key`, `test_sign_verify`, `test_verify_tampered_data`, `test_verify_wrong_key`, `test_pem_roundtrip`, `test_fingerprint_stable`, `test_keystore_encrypted_on_disk`, `test_keystore_wrong_password`, `test_rotate_archives_old_key`, `test_known_hosts_states`, `test_wrap_unwrap`, `test_unwrap_wrong_key`, `test_derive_channel_keys_match_and_differ`, `test_cert_valid`, `test_cert_tampered`, `test_cert_expired`.
Youssef also adds the session-scoped RSA key fixture to `conftest.py` on Day 1, so everyone's tests stay fast.

### 5.3 Karim Marwan — Authentication, CLI and demo

| # | Task | Acceptance criteria | Est. |
|---|---|---|---|
| K1 | `passwords.py`: `hash_password`, `verify_password`, `check_password_policy` | Same password hashed twice gives different strings (different salts). Correct password verifies, wrong one does not. Stored format parses. Hashing takes ≥ 100 ms (slow on purpose); tests may pass a lower `iterations`. | 3 h |
| K2 | `userstore.py`: `UserStore` | Register then authenticate works. Duplicate username → `RegistrationError`. Weak password → `RegistrationError`. Unknown user and wrong password raise the **same** message. 5 failures lock the account; correct password is refused while locked; lock expires. The JSON file never contains the plaintext password. Survives restart. Concurrent registrations from 10 threads do not corrupt the file. | 5 h |
| K3 | `sessions.py`: `SessionManager` | Tokens are unique and ≥ 43 chars. Valid token returns the username. Expired or revoked token → `AuthenticationError`. | 2 h |
| K4 | `cert_auth.py`: challenge-response login using Youssef's `sign` / `verify_signature` | Correct key signs a verifiable response. Signature for another username or another challenge fails. Reusing an old challenge fails (server keeps a challenge only once). | 3 h |
| K5 | Server-side auth handlers `handle_register`, `handle_login`, `handle_cert_login` (take a parsed message dict, return a reply dict) | Adam's server calls them without knowing auth internals. | 3 h |
| K6 | **CLI** `scs/__main__.py`: `argparse` subcommands (`keygen`, `rotate`, `server`, `client`), the client command loop (`/register`, `/login`, `/certlogin`, `/msg`, `/users`, `/rekey`, `/history`, `/quit`), `--verbose` output, `--tamper` flag. Built on Adam's `ChatClient` API (section 4.7); use a fake client until it merges. | Demo script 6.4 runs start to finish from the CLI. | 5 h |
| K7 | Attack tests 4, 5, 8 (section 9) | Pass in CI. | 3 h |
| K8 | `README.md` + user manual appendix | A teammate who has never run it can install, start the server and two clients, and run the tests using only the README. | 2 h |
| K9 | `docs/slides/qa.md` (collect everyone's questions) + record the backup demo video | Video ≤ 5 min, saved by Dec 17. | 2 h |
| K10 | Build the code zip and run the clean-clone check (section 12) | Zip unzips, installs, and passes tests on another laptop. | 1 h |
| K11 | Report: 4.5, P3-Q2, P3-Q3, P4-Q2, 6.1, 6.4, 7 | Explain salts, slow hashing, lockout, challenge-response vs. passwords; test results table with coverage. | 5 h |

**Tests Karim writes** (`test_passwords.py`, `test_userstore.py`, `test_sessions.py`, `test_cert_auth.py`, `test_cli.py`):
`test_hash_unique_salts`, `test_verify_correct_and_wrong`, `test_hash_format`, `test_policy_rejects_weak`, `test_register_and_login`, `test_duplicate_user`, `test_same_error_unknown_user_and_bad_password`, `test_lockout_and_expiry`, `test_no_plaintext_in_file`, `test_persistence`, `test_concurrent_register`, `test_token_issue_validate`, `test_token_expiry`, `test_token_revoke`, `test_cert_login_ok`, `test_cert_login_wrong_user`, `test_cert_login_wrong_challenge`, `test_challenge_single_use`, `test_cli_keygen_creates_files`, `test_cli_parses_commands`.
Use `monkeypatch` on `time.time` for lockout and expiry tests instead of `sleep`.

### 5.4 Adam Heshmat — Networking, integration, report

| # | Task | Acceptance criteria | Est. |
|---|---|---|---|
| A1 | Day 1: create repo, folder structure, stubs, `errors.py`, `config.py`, CI workflow, CODEOWNERS, PR template, `.gitignore` | Everyone can clone, `pip install -r requirements.txt`, and run `pytest` (stubs skipped). | 4 h |
| A2 | `framing.py` | Round trip of frames of size 0, 1 KB, 1 MB. Oversized frame → `ProtocolError`. Partial reads handled (`recv` loop). | 2 h |
| A3 | `secure_channel.py` | Round trip over a `socket.socketpair()`. Replayed frame, reordered frame, tampered ciphertext → rejected. Wrong direction key → `IntegrityError`. | 4 h |
| A4 | `protocol.py` handshake (section 6) | Client and server derive the same keys. Fingerprint mismatch aborts the client with a clear warning. | 5 h |
| A5 | `server.py`: multi-client server, broadcast and direct messages, `/users`, logout | 3 clients chat at once; unauthenticated clients cannot send `CHAT`. A crash in one client thread does not stop the server. | 5 h |
| A6 | `client.py`: `ChatClient` library + `running_server` test fixture in `conftest.py` | Karim's CLI and everyone's attack tests can use them; fixture available by Dec 13. | 3 h |
| A7 | Rekey in the running app | After `/rekey` (or `REKEY_AFTER_MESSAGES`), messages keep flowing with new keys. | 2 h |
| A8 | Integration tests: `test_handshake.py`, `test_chat_e2e.py` | All pass in CI. | 3 h |
| A9 | **Report owner**: cover, 1, 2, 4.6, P4-Q1, P4-Q3, contribution table; merge all sections into `Report.docx`, format, export PDF | Draft to the team Dec 17 18:00; final Dec 17 23:59. | 6 h |
| A10 | Submit on Dec 18 and post the confirmation | Done before the deadline. | 1 h |

**Until Dec 12**, Adam builds against the Day 1 stubs using a temporary `tests/fakes.py` that implements the interfaces with the simplest possible pycryptodome calls. As each real module merges, delete its fake and re-run the integration tests.

---

## 6. Integration flow of the chat app

### 6.1 Order of operations

Key exchange comes **before** login, so the password never crosses the network in clear.

```
Client                                             Server
  |  TCP connect                                     |
  |------------------------------------------------->|
  |  HELLO {server_pub_pem, server_nonce, version}   |   (plaintext)
  |<-------------------------------------------------|
  |  check fingerprint with KnownHosts (TOFU)        |
  |  session_key = create_session_key()              |
  |  KEY_EXCHANGE {wrap_session_key(pub, key),       |   (plaintext, but key is RSA-OAEP wrapped)
  |                client_nonce}                     |
  |------------------------------------------------->|  unwrap_session_key(priv, wrapped)
  |  both: (c2s, s2c) = derive_channel_keys(key, client_nonce, server_nonce)
  |  KEY_ACK {sign(server_priv, transcript_hash)}    |   proves server owns the key
  |<-------------------------------------------------|
  |========= everything below is AES-256-GCM via SecureChannel =========|
  |  LOGIN {username, password}                      |  UserStore.authenticate (PBKDF2)
  |  -- or REGISTER {username, password, pub_pem?}   |  UserStore.register
  |  -- or CERT_LOGIN_START {username}               |
  |        CERT_CHALLENGE {username, challenge}  <---|  ChallengeStore.issue
  |        CERT_LOGIN {username, challenge, signature} -->|  verify_challenge (RSA-PSS)
  |  AUTH_OK {token}                                 |  SessionManager.issue
  |<-------------------------------------------------|
  |  CHAT {token, to, text, sha256(text)}            |  validate token, verify sha256,
  |------------------------------------------------->|  forward to recipient(s) on their channel
  |  BROADCAST {from, text, sha256, ts}              |
  |<-------------------------------------------------|
  |  receiver: verify_sha256(text, digest) -> ✔      |
  |  EncryptedChatLog.append(entry)                  |  (data at rest)
  |  REKEY {...} / LOGOUT {token}                    |
```

`REKEY {reply}` is sent by `SecureChannel` itself, as the last message under the old key. The sender then derives its next key from the old one with HKDF (like the TLS 1.3 KeyUpdate), and the receiver does the same. `reply: true` asks the other side to change its key too. It also happens automatically after `REKEY_AFTER_MESSAGES` messages.

`transcript_hash = sha256(HELLO bytes || KEY_EXCHANGE bytes)`. The `KEY_ACK` signature stops a man in the middle from swapping the server key.

### 6.2 Which module is used where

| Step | Module and function | Owner |
|---|---|---|
| Server key on disk | `KeyStore.get_or_create` / `rotate_keypair` | Youssef |
| Server key check | `fingerprint`, `KnownHosts.check` | Youssef |
| Session key transport | `create_session_key`, `wrap_session_key`, `unwrap_session_key` | Youssef |
| Handshake proof | `sign`, `verify_signature`, `sha256` | Youssef, Mohammed |
| Channel encryption | `symmetric.encrypt/decrypt` with AAD + seq | Mohammed |
| Bulk sending | `EncryptionWorker` in the client send path | Mohammed |
| Integrity of messages | GCM tag + `sha256` digest inside the payload | Mohammed |
| Login | `UserStore.authenticate`, `hash_password` | Karim Marwan |
| Certificate login | `cert_auth.*`, `issue_certificate`, `verify_certificate` | Karim Marwan, Youssef |
| Sessions | `SessionManager` | Karim Marwan |
| Chat history at rest | `EncryptedChatLog` (PBKDF2 + AES-GCM) | Mohammed |
| Commands, `--verbose`, `--tamper` | `scs/__main__.py` CLI | Karim |
| Sockets, handshake, routing | `framing`, `SecureChannel`, `protocol`, `ChatServer`, `ChatClient` | Adam |

### 6.3 Error handling

| Error | Server action | Client action |
|---|---|---|
| `IntegrityError` on a frame | Log "tampered frame", close that connection | Print "⚠ message rejected: integrity check failed", close |
| `ProtocolError` (replay, bad type) | Send `ERROR`, close | Print reason, close |
| `AuthenticationError` | Send `AUTH_FAIL` (generic message) | Print "login failed" |
| Fingerprint `mismatch` | — | Abort with a big warning, do not send anything |

### 6.4 Demo script (rehearse this exact sequence)

1. `python -m scs keygen --name server` → show encrypted PEM file.
2. Start server with `--verbose`. Start client A and client B.
3. Client A: first connection shows "new server fingerprint, trust? y". Second run shows "match".
4. A registers, B registers; open `data/users.json` → only PBKDF2 hashes.
5. Wrong password 5× → account locked.
6. A and B chat; verbose output shows nonce, ciphertext, tag, and "SHA-256 ✔".
7. Run Wireshark (or `tcpdump`) on the loopback interface → only ciphertext visible.
8. Client with `--tamper` → receiver rejects the message.
9. Certificate login with a user key pair.
10. `/rekey`, then `python -m scs rotate --name server` and reconnect → new fingerprint warning, explained as key rotation.
11. `/history` → decrypted log; show the raw log file is ciphertext.

---

## 7. Timeline

| Date | Who | What | Done when |
|---|---|---|---|
| **Sun Dec 6** | Everyone | Kick-off meeting (1 h). Read this plan. Agree on interfaces in section 4. | Everyone has commented "agreed" on the PLAN PR. |
| **Mon Dec 7** | Adam | A1: repo, structure, CI, stubs, `errors.py`, `config.py`. | **Phase 1 done:** `main` has stubs, CI is green. |
| | Youssef | Y9: `docs/design.md` draft; RSA key fixture in `conftest.py`. | Design draft on `main`. |
| | Mohammed | Slides template in `docs/slides/`. | Template on `main`. |
| | Karim | `__main__.py` skeleton with all subcommands (printing "not implemented"). | `python -m scs --help` works. |
| Dec 7 | Everyone | Clone, set up venv, run `pytest`. | Everyone's machine works. |
| **Dec 8–9** | Mohammed | M1, M2, M5 | PR open with tests. |
| | Youssef | Y1, Y2 | PR open with tests. |
| | Karim | K1, K3 | PR open with tests. |
| | Adam | A2, A3 with `tests/fakes.py` | PR open with tests. |
| **Wed Dec 9** | Everyone | Stand-up (20 min). **Internal Phase 2 demo**: each shows their round-trip tests. | |
| **Dec 10–12** | Mohammed | M3, M4, M6 | Merged. |
| | Youssef | Y3–Y7 | Merged. |
| | Karim | K2, K4, K5 | Merged. |
| | Adam | A4, A5, A6 against fakes | Two clients can chat using fakes. |
| **Sat Dec 12** | Everyone | **Code freeze for modules**: all module PRs merged. **Internal Phase 3 demo.** | All unit tests green on `main`. |
| **Dec 13–15** | Adam | Replace fakes with real modules, A7, A8; `running_server` fixture by Dec 13. | Integration tests green. |
| | Mohammed | M7 chat log, M8 benchmark, M9 attack tests. | Merged. |
| | Youssef | Y8 attack tests; run benchmark and make charts. | Merged; charts in `docs/diagrams/`. |
| | Karim | K6 full CLI, K7 attack tests, K8 README. | Demo script 6.4 runs from the CLI. |
| | Everyone | Fix bugs found in your module within 12 h. | |
| **Tue Dec 15** | Everyone | **Feature freeze. Internal Phase 4 demo** (Karim drives). Only bug fixes after this. | |
| **Dec 16** | Each person | Write your report sections (`docs/report/sections/<name>.md`), make your slides, write 5 Q&A questions. Karim pastes test results into `docs/test-results/`. | Pushed by 23:59. |
| **Thu Dec 17** | Adam | Merge report into `Report.docx`, export PDF. | Draft to the team by 18:00. |
| | Mohammed | Merge slides, check timing. | Deck final by 23:59. |
| | Karim | Collect `qa.md`, record backup demo video. | Both on `main`. |
| | Youssef | Final references pass, proofread the whole report. | Comments to Adam by 21:00. |
| Dec 17 evening | Everyone | Read the whole report, **full presentation rehearsal** with timer, practice Q&A. | Fixes pushed by 23:59. |
| **Fri Dec 18** | Karim, Youssef, Adam | Karim builds the zip, Youssef tests it on another laptop, Adam runs the final checks (section 12) and **submits**. | Submitted before the deadline. |

**Meetings:** kick-off Dec 6, stand-ups Dec 9, 12, 15 (20 min each, demo + blockers), rehearsal Dec 17. Youssef writes 3-line minutes in `docs/meetings.md`; the spec asks for regular team meetings and the report can cite them.

**If someone is late:** tell the group the moment you know. Adam keeps the fake for that module so integration does not stop, and the person who finishes their tasks first picks up the late task.

---

## 8. Git workflow

### 8.1 Branches

- `main` is protected: no direct pushes, PR required, CI must pass, 1 approval required.
- One branch per task: `<type>/<owner>-<short-description>`
  - `feat/mohammed-aes-gcm`, `feat/youssef-keystore`, `feat/karim-pbkdf2`, `feat/adam-secure-channel`
  - `fix/…`, `test/…`, `docs/…`
- Keep branches small (one task from section 5). Rebase on `main` before opening the PR: `git fetch && git rebase origin/main`.

### 8.2 Commits

Conventional-style messages:

```
feat(crypto): add AES-GCM encrypt/decrypt with AAD
test(auth): add lockout and expiry tests
fix(net): reject replayed frames
docs(report): add Phase 3 answers
```

### 8.3 Pull requests

1. Open the PR with the template (`.github/pull_request_template.md`):

```markdown
## What
<one paragraph>

## Plan task
<e.g. M1, Y4>

## How to test
pytest tests/test_symmetric.py -v

## Checklist
- [ ] Tests added and passing locally
- [ ] Signatures match PLAN.md section 4 (or PLAN.md updated in this PR)
- [ ] No keys, passwords, or data/ files committed
- [ ] black + ruff clean
```

2. **Reviewer pairs** (also in `CODEOWNERS`):

| Author | Reviewer |
|---|---|
| Mohammed (crypto) | Youssef |
| Youssef (crypto/asymmetric, keymgmt) | Mohammed |
| Karim Marwan (auth) | Youssef |
| Adam (net, docs) | Karim Marwan |
| Anything that changes section 4 | Adam + the module owner |

3. Reviewer answers within **12 hours**. Check: correct crypto usage (rules in section 2), tests cover the acceptance criteria, no secrets.
4. **Squash merge**, delete the branch.

`.github/CODEOWNERS`:

```
/scs/crypto/symmetric.py   @<mohammed-github>
/scs/crypto/worker.py      @<mohammed-github>
/scs/crypto/hashing.py     @<mohammed-github>
/scs/crypto/asymmetric.py  @<youssef-github>
/scs/keymgmt/              @<youssef-github>
/scs/auth/                 @<karim-github>
/scs/net/                  @Adamheshmat
/scs/net/chatlog.py        @<mohammed-github>
/scs/__main__.py           @<karim-github>
/README.md                 @<karim-github>
/scripts/                  @<mohammed-github>
/docs/report/              @Adamheshmat
/docs/slides/              @<mohammed-github>
/PLAN.md                   @Adamheshmat
/scs/errors.py             @Adamheshmat
/scs/config.py             @Adamheshmat
```

### 8.4 CI (`.github/workflows/tests.yml`)

```yaml
name: tests
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.11" }
      - run: pip install -r requirements.txt
      - run: ruff check .
      - run: black --check .
      - run: pytest --cov=scs --cov-report=term-missing
```

The spec asks for version control and code reviews in every phase; screenshots of the PR list and review comments go into the report's methodology section.

---

## 9. Testing strategy

| Level | Where | Who | Target |
|---|---|---|---|
| Unit tests | `tests/test_*.py` | Module owner | Every acceptance criterion in section 5 has a test. ≥ 85% line coverage per module. |
| Known-answer tests | hashing, HMAC | Mohammed | NIST / RFC vectors |
| Negative / security tests | every module | Module owner | Wrong key, tampered data, wrong password, expired token |
| Integration tests | `tests/integration/test_handshake.py`, `test_chat_e2e.py` | Adam | Real server on a random port in a thread, 2–3 real clients |
| Attack tests | `tests/integration/test_attacks.py` | Shared (owner per test below) | See below |
| Performance (for the report) | `scripts/benchmark.py` | Mohammed (script), Youssef (charts) | AES-GCM MB/s, RSA keygen/sign/verify time, PBKDF2 time |
| Manual demo test | Demo script 6.4 | Everyone, Dec 15 and 17 | Runs without errors |

**Attack tests (owner in brackets).** Adam provides a `running_server` fixture in `tests/conftest.py` by Dec 13 so everyone can write these.

1. `test_tampered_frame_rejected` — flip a bit in a ciphertext in transit. (Mohammed)
2. `test_replayed_frame_rejected` — resend an old frame. (Mohammed)
3. `test_reordered_frames_rejected`. (Mohammed)
4. `test_chat_before_login_rejected`. (Karim)
5. `test_wrong_password_and_lockout_over_network`. (Karim)
6. `test_server_key_change_detected` — client sees `mismatch`. (Youssef)
7. `test_mitm_key_swap_detected` — fake server with a different key fails `KEY_ACK`. (Youssef)
8. `test_expired_token_rejected`. (Karim)
9. `test_password_not_in_traffic` — capture bytes sent, assert the password does not appear. (Youssef)
10. `test_chatlog_tamper_detected`. (Mohammed)

**Commands**

```
pytest -v                                   # all tests
pytest tests/test_symmetric.py -v           # one module
pytest --cov=scs --cov-report=html          # coverage report in htmlcov/
pytest -m "not slow"                        # skip slow RSA-3072 tests
```

Save the final run as `docs/test-results/pytest-output.txt` and `coverage.txt` for the report.

---

## 10. Report outline

> **Updated Dec 16:** the report now uses a shorter, normal outline (no question headings, no performance section, one appendix). The sections, owners and what to write are in `docs/report/sections/` and `docs/report/README.md`; they replace the table below.

**Format:** Word (`Report.docx`) **and** PDF. Owner: Adam (merging, formatting, export). Each person writes their sections as Markdown first in `docs/report/sections/`. Every person writes roughly the same amount: about 5–6 pages each.

The report is marked on four criteria, 25% each: **Literature survey**, **Research objectives**, **Research methodology**, **Analysis of results and conclusions**. The outline below covers all four and answers every phase question explicitly (use the question text as a sub-heading so the marker finds it).

| # | Section | Writer | Rubric criterion | Spec questions answered |
|---|---|---|---|---|
| — | Cover page (course, title, team names and IDs, date), table of contents | Adam | — | — |
| 1 | **Abstract** (150–200 words) | Adam | All | — |
| 2 | **Introduction**: problem, motivation, scope, the six user stories | Adam | Research objectives | — |
| 3 | **Research objectives**: numbered objectives O1–O6, one per module, each measurable (e.g. "O1: messages encrypted with AES-256-GCM; any modification detected") | Youssef (owners send one line each) | Research objectives | — |
| 4 | **Literature survey** | | Literature survey | |
| 4.1 | Symmetric ciphers: DES vs AES, modes ECB/CBC/CTR/GCM/EAX, why AEAD, nonce reuse | Mohammed | | |
| 4.2 | Hash functions: MD5 vs SHA-1 vs SHA-256, collisions, HMAC | Mohammed | | |
| 4.3 | Public key: RSA vs ECC, OAEP vs PKCS#1 v1.5, PSS signatures, key sizes | Youssef | | |
| 4.4 | Key management: hybrid encryption, key distribution, PKI and certificates, key rotation, TOFU | Youssef | | |
| 4.5 | Authentication: password storage (plain/hashed/salted/slow), PBKDF2 vs bcrypt vs Argon2, challenge-response, MFA | Karim Marwan | | |
| 4.6 | Securing internet services: TLS 1.3 handshake as the model for our design, Signal briefly | Adam | | |
| 4.7 | Critical comparison table and why we chose each technique | Mohammed (owners send one row each) | | |
| 5 | **Methodology** | | Research methodology | |
| 5.1 | **Phase 1: Design and planning.** Requirements (functional/non-functional), architecture diagram, module interfaces, threat model (eavesdropper, active MITM, stolen database, stolen disk), team process (Git, reviews, meetings) | Youssef | | **P1-Q1** key components · **P1-Q2** cryptographic techniques · **P1-Q3** main functions of each module |
| 5.2 | **Phase 2: Cryptographic modules.** Block cipher design + code excerpts; public key module; hashing module | Mohammed, Youssef | | **P2-Q1** how the block cipher works (Mohammed) · **P2-Q2** role of the public key module (Youssef) · **P2-Q3** how hashing ensures integrity (Mohammed) |
| 5.3 | **Phase 3: Key management and authentication.** Keystore, exchange, rotation, certificates; password and certificate login | Youssef, Karim Marwan | | **P3-Q1** how key management secures distribution and storage (Youssef) · **P3-Q2** which authentication mechanisms (Karim Marwan) · **P3-Q3** how identities are verified (Karim Marwan) |
| 5.4 | **Phase 4: Integration and testing.** Protocol sequence diagram, module integration table (6.2), test plan | Adam (Q1, Q3), Karim (Q2) | | **P4-Q1** how modules are integrated · **P4-Q2** what types of tests · **P4-Q3** how the suite secures internet services |
| 6 | **Results and analysis** | | Analysis of results | |
| 6.1 | Test results: table of all tests, pass/fail, coverage % | Karim | | P4-Q2 evidence |
| 6.2 | Security evaluation: each attack test vs threat model, outcome | Mohammed | | P4-Q3 evidence |
| 6.3 | Performance: benchmark tables/charts (AES throughput, RSA timings, PBKDF2 cost vs iterations) | Youssef | | |
| 6.4 | Screenshots: verbose demo, Wireshark capture showing ciphertext, users.json with hashes, tamper rejection | Karim | | |
| 6.5 | Limitations: no forward secrecy (RSA key transport), JSON certs not X.509, single server, CLI only | Mohammed | | |
| 7 | **Conclusions and future work**: objectives O1–O6 met?, lessons learned, future work (ECDHE for forward secrecy, Argon2, TLS, GUI, E2E between clients) | Karim | Conclusions | |
| 8 | **References** (IEEE style): FIPS 197 (AES), NIST SP 800-38D (GCM), FIPS 180-4 (SHA-2), RFC 2104 (HMAC), RFC 8017 (PKCS#1 v2.2: OAEP, PSS), RFC 8018 (PBKDF2), NIST SP 800-63B (passwords), RFC 8446 (TLS 1.3), RFC 5869 (HKDF), OWASP Password Storage Cheat Sheet, pycryptodome docs, course lectures | Youssef compiles; everyone adds theirs | Literature survey | |
| A | **Appendices**: user manual (install, run, commands) — Karim; full test output — Karim; team contribution table (who did what, with commit counts) — Adam; meeting minutes — Youssef | Karim, Adam, Youssef | Quality of documentation | |

**Phase question answer template** (each answer 150–300 words + one diagram or code excerpt):

> **Phase 2, Question 1: How does the block cipher module work?**
> *Short answer (2 sentences).* … *Details:* … *In our code:* `scs/crypto/symmetric.py`, function `encrypt` … *Figure 3: AES-GCM encryption flow.*

**Style:** 11-pt font, numbered headings, numbered figures and tables with captions, every figure referenced in the text, code excerpts ≤ 15 lines each.

---

## 11. Slides outline

The presentation is marked on: **Relevance and organisation of ideas 50%**, **Answering questions 30%**, **Presentation language 20%**. So: cover the topic deeply, keep a clear structure, and everyone must be able to answer questions about the **whole** system, not only their module.

Target: 15–18 slides, ~15 minutes + live demo + Q&A. Owner: **Mohammed** (template, merging, timing). Each person presents 4–5 slides.

| # | Slide | Presenter |
|---|---|---|
| 1 | Title: Secure Communication Suite, team names | Adam |
| 2 | Problem and the six user stories | Adam |
| 3 | Objectives and threat model | Youssef |
| 4 | Architecture: six modules and how they connect (diagram) | Youssef |
| 5 | Phase 1: design process, interfaces, Git workflow (PR screenshot) | Karim |
| 6 | Block cipher: AES-256-GCM, nonce, tag, AAD (diagram) — **P2-Q1** | Mohammed |
| 7 | The threaded EncryptionWorker and the nonce-reuse fix | Mohammed |
| 8 | Hashing: SHA-256 + HMAC, integrity check demo — **P2-Q3** | Mohammed |
| 9 | Public key: RSA-OAEP and PSS — **P2-Q2** | Youssef |
| 10 | Key management: keystore, hybrid key exchange, rotation, TOFU — **P3-Q1** | Youssef |
| 11 | Authentication: PBKDF2, salt, lockout — **P3-Q2** | Karim Marwan |
| 12 | Certificate login: challenge-response sequence — **P3-Q3** | Karim Marwan |
| 13 | Integration: handshake sequence diagram — **P4-Q1** | Adam |
| 14 | **Live demo** (demo script 6.4, 4–5 min). Backup: recorded video in case of failure | Karim drives, each owner narrates their part |
| 15 | Testing: test types, numbers, coverage — **P4-Q2** | Karim |
| 16 | Securing internet services: Wireshark capture, attack tests — **P4-Q3** | Adam |
| 17 | Performance results | Mohammed |
| 18 | Limitations, future work, conclusion | Adam |
| 19 | Questions | All |

**Q&A preparation (Karim collects into `docs/slides/qa.md`):** On Dec 16, each person writes 5 likely questions about their module in `docs/slides/qa.md` with answers, and everyone reads all of them before the Dec 17 rehearsal. Examples: "Why GCM and not CBC?", "What happens if a nonce repeats?", "Why not MD5?", "Why OAEP and not textbook RSA?", "How do you get forward secrecy?", "Why is slow hashing good?", "What stops a MITM?", "How do you rotate keys without breaking users?".

---

## 12. Submission checklist

**Code** (Karim checks)

- [ ] All PRs merged; `main` CI green.
- [ ] `pytest -v` passes on a clean clone in a fresh venv (do this on someone else's laptop).
- [ ] Demo script 6.4 runs end to end on a clean clone.
- [ ] `README.md` has: requirements, install, how to run server/client, commands, how to run tests, team list.
- [ ] No `data/`, `.venv/`, `__pycache__/`, `.pem`, or real passwords in the repo (`git ls-files | grep -E "data/|\.pem$"` returns nothing).
- [ ] `requirements.txt` is complete (`pip freeze` checked).
- [ ] Every public function has a docstring; `ruff` and `black --check` clean.
- [ ] Tag the release: `git tag v1.0 && git push --tags`.

**Report** (Adam checks)

- [ ] All 12 phase questions answered under their own headings (P1-Q1 … P4-Q3).
- [ ] All four rubric criteria clearly present: literature survey, objectives, methodology, results + conclusions.
- [ ] Figures numbered, captioned, referenced; references in IEEE style.
- [ ] Team names and student IDs on the cover.
- [ ] Spell-checked; read fully by at least two people.
- [ ] Saved as **`Report.docx`** and **`Report.pdf`**; PDF opens and looks identical.

**Slides** (Mohammed checks)

- [ ] `Presentation.pptx` (and a PDF copy) final.
- [ ] Demo rehearsed; backup demo video recorded.
- [ ] Q&A file read by everyone.

**Zip** (Karim builds, Youssef tests it on another laptop)

- [ ] Build: `git archive --format=zip --prefix=secure-comm-suite/ -o CSE461_SecureCommSuite_Code.zip v1.0` (includes only tracked files, so no keys or venv).
- [ ] Unzip into a temp folder, install, run tests: still passes.
- [ ] Final upload contains: `Report.docx`, `Report.pdf`, `CSE461_SecureCommSuite_Code.zip` (+ slides if required).

**Submit**

- [ ] **One member (Adam) submits** before the deadline on **Friday, Dec 18**.
- [ ] Screenshot of the submission confirmation posted to the team chat.

---

## 13. Spec coverage matrix

| Spec item | Where it is satisfied |
|---|---|
| Block Cipher Module (AES or DES) | `scs/crypto/symmetric.py`, `worker.py` |
| Public Key Cryptosystem Module (RSA or ECC) | `scs/crypto/asymmetric.py` |
| Hashing Module (SHA-256 or MD5) | `scs/crypto/hashing.py` |
| Key Management Module (generation, distribution, storage) | `scs/keymgmt/keystore.py` (generation, storage, rotation), `exchange.py` (distribution), `certificates.py` |
| Authentication Module (password or certificate) | `scs/auth/` — **both** password and certificate login |
| Internet Services Security Module | `scs/net/` — encrypted chat in transit, encrypted log at rest |
| User story: encrypt messages with a block cipher | `SecureChannel` uses AES-GCM for every chat frame |
| User story: share keys with public key crypto | RSA-OAEP session key wrapping in the handshake |
| User story: verify integrity with hashing | GCM tag + SHA-256 digest shown with ✔ on every message; HMAC available |
| User story: manage keys securely | `KeyStore` (encrypted PEM), `rotate`, `KnownHosts` |
| User story: authenticate to the system | `/register`, `/login`, `/certlogin`, session tokens, lockout |
| User story: secure internet services | Client/server chat, Wireshark proof, attack tests |
| Skeleton `EncryptionWorker` | `scs/crypto/worker.py` (fixed nonce handling), used in client send path |
| Phase 1 deliverables (plan, SRS, design) | `PLAN.md`, `docs/design.md`, report section 5.1 |
| Phase 2 deliverables | Merged modules + unit tests by Dec 12 |
| Phase 3 deliverables | Merged modules + unit tests by Dec 12 |
| Phase 4 deliverables (integrated suite, test cases, test results) | Dec 15 + `docs/test-results/` |
| Version control, code reviews, regular meetings | Section 8, `CODEOWNERS`, `docs/meetings.md` |
| Presentation + demo at the end of each phase | Internal demos Dec 9, 12, 15; final presentation |
| Submission: Word + PDF report + code zip | Section 12 |
