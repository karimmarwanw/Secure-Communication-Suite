# Phase 1 Design

The design deliverable of Phase 1: requirements, architecture, threat model and module design. The task plan, interfaces and timeline are in [PLAN.md](../PLAN.md); this file describes *what* the suite is and *why* it is built this way. Report section 5.1 (P1-Q1 to P1-Q3) is written from it.

## 1. Requirements

### 1.1 Functional requirements

| ID | The suite shall ... | Module |
|---|---|---|
| FR1 | let a user register with a username, a password and optionally an RSA public key | Authentication |
| FR2 | log a user in with a password, or with a signed challenge from their private key | Authentication |
| FR3 | send a message to one online user, or to all online users | Internet services |
| FR4 | list the users who are online | Internet services |
| FR5 | log a user out and end their session | Authentication, internet services |
| FR6 | change the channel keys on request (`/rekey`) and automatically every 1000 messages | Internet services |
| FR7 | keep an encrypted history of each user's messages and show it (`/history`) | Hashing + block cipher (chat log) |
| FR8 | generate, store and rotate RSA key pairs (`keygen`, `rotate`) | Key management |
| FR9 | remember the server's key fingerprint and warn when it changes | Key management, internet services |
| FR10 | show the cryptography at work (`--verbose`) and demonstrate tamper detection (`--tamper`) | Command-line interface |

### 1.2 Non-functional requirements

| ID | Requirement |
|---|---|
| NFR1 Security | AES-256-GCM for all traffic after the handshake; RSA keys of at least 2048 bits; OAEP and PSS with SHA-256; passwords stored only as salted PBKDF2-HMAC-SHA256 with 600,000 iterations; no password, key or token ever written in plain text. |
| NFR2 Reliability | A failure in one client's connection closes only that connection; the server keeps serving the others. |
| NFR3 Availability | One client cannot exhaust the server: frames at most 1 MiB, messages at most 10,000 characters, a 10 s handshake limit, at most 100 connections, a queue of at most 100 waiting messages per client. |
| NFR4 Portability | Python 3.11 or newer, pycryptodome only; runs on Windows, macOS and Linux. |
| NFR5 Maintainability | Every public function documented; `ruff` and `black` clean; at least 85% test coverage; tests run on every push (GitHub Actions). |
| NFR6 Usability | Clear error messages, and a loud warning that stops the connection when a server's key changes. |

## 2. Architecture

![Architecture of the suite](diagrams/architecture.png)

The suite is one Python package, `scs`, with a sub-package per module. The networking stack (pink) is the integration point: each layer uses only the layer below it and the modules beside it.

| Package | Contents | Owner |
|---|---|---|
| `scs/crypto/` | `symmetric.py` (AES-256-GCM, file encryption), `worker.py` (threaded workers), `hashing.py` (SHA-256, HMAC), `asymmetric.py` (RSA, hybrid encryption) | Mohammed (cipher, hashing, hybrid), Yousef (RSA) |
| `scs/keymgmt/` | `keystore.py` (encrypted key files, rotation, known hosts), `exchange.py` (session keys, HKDF), `certificates.py` (mini certificates) | Yousef |
| `scs/auth/` | `passwords.py`, `userstore.py`, `sessions.py`, `cert_auth.py`, `handlers.py` | Karim |
| `scs/net/` | `framing.py`, `secure_channel.py`, `protocol.py`, `server.py`, `client.py` | Adam |
| `scs/net/chatlog.py` | encrypted chat history | Mohammed |
| `scs/__main__.py` | command-line interface | Karim |
| `scs/errors.py`, `scs/config.py` | shared exceptions and constants | everyone |

## 3. Threat model

**Assets.** Message contents, user passwords, private keys, session tokens, the chat history, and the availability of the service.

**Trust assumptions.** The server and the users' own computers are trusted: someone who controls the server can read messages (encryption is per connection, as with TLS to a website). The cryptographic primitives (AES, RSA, SHA-256) are assumed secure. Side-channel attacks on the machines are out of scope.

| Attacker | Can | Defence | What is left |
|---|---|---|---|
| **Eavesdropper** on the network | Read every byte sent | AES-256-GCM after the handshake; the password is only sent inside the encrypted channel | Message sizes and timing are visible |
| **Active man in the middle** | Change, replay, reorder, drop, inject and reflect messages; pretend to be the server | GCM tag; sequence number and direction in the AAD; one key per direction; server's RSA-PSS signature over the handshake; fingerprint pinning (TOFU) | An attacker present on a client's very first connection is trusted; no forward secrecy |
| **Stolen user database** (`users.json`) | Read every stored record and guess passwords offline | Salted PBKDF2, 600,000 iterations; tokens stored only as hashes | Weak passwords can still be guessed slowly; the password policy rejects the weakest |
| **Stolen disk** (keys, chat logs) | Read the key and log files | Private keys encrypted with scrypt + AES-256-CBC (PKCS#8); chat log lines encrypted with AES-GCM under a PBKDF2 key | Security rests on the strength of the owner's password |
| **Malicious client** | Send huge or malformed frames, guess passwords, read slowly, open many connections, use another user's name | Size limits, timeouts, connection limit, lockout after 5 failed logins, sender taken from the token, slow readers disconnected | One client can still use all 100 connections (no limit per address) |

## 4. Module design

**Block cipher (Mohammed).** `encrypt(key, plaintext, aad)` uses AES-256 in GCM mode with a new random 12-byte nonce on every call and returns an `EncryptedBlob` (nonce, ciphertext, 16-byte tag); `decrypt` raises `IntegrityError` on any change to the ciphertext, tag, nonce or AAD. EAX mode is also supported. `encrypt_file` / `decrypt_file` protect files. `EncryptionWorker` and `DecryptionWorker` are the specification's threaded skeleton, fixed to use a new nonce per message (the skeleton reused one cipher object, which repeats the nonce).

**Hashing (Mohammed).** `sha256`, `sha256_hex` and `sha256_file` (streamed in chunks), plus `hmac_sha256`. The `verify_*` functions compare in constant time.

**Public key (Yousef).** `generate_rsa_keypair` (at least 2048 bits), `rsa_encrypt` / `rsa_decrypt` with OAEP and SHA-256, `sign` / `verify_signature` with PSS and SHA-256, PEM conversion that refuses weak and private keys, and `fingerprint` (SHA-256 of the key). Mohammed's `hybrid_encrypt` / `hybrid_decrypt` combine RSA-OAEP with AES-GCM for data larger than one RSA block.

**Key management (Yousef).** `KeyStore` saves private keys as password-protected PKCS#8 files (scrypt, then AES-256-CBC), creates the server key on first run and rotates keys while archiving the old ones. `KnownHosts` pins server fingerprints (new, match, mismatch). `exchange.py` creates and wraps the 32-byte session key and derives the two channel keys with HKDF-SHA256. `certificates.py` issues and verifies small JSON certificates signed by a CA key.

**Authentication (Karim).** Passwords are hashed with PBKDF2-HMAC-SHA256 (600,000 iterations, 16-byte salt) and checked against a password policy. `UserStore` gives the same error for an unknown user and a wrong password and locks an account for 5 minutes after 5 failures. `SessionManager` issues 256-bit tokens valid for one hour and keeps only their SHA-256 hash. `cert_auth` implements RSA challenge-response login with single-use, 60-second challenges, and `AuthHandlers` turns REGISTER, LOGIN and certificate-login messages into replies for the server.

**Internet services (Adam).** `framing` sends length-prefixed JSON frames. `SecureChannel` encrypts each message with AES-256-GCM, numbers it, authenticates the number and direction as AAD and rekeys with an HKDF chain. `protocol` runs the three-message handshake (HELLO, KEY_EXCHANGE, KEY_ACK). `ChatServer` serves each client in its own thread, routes direct and broadcast messages, checks tokens and digests and enforces the limits of NFR3. `ChatClient` is the library the command-line interface and the tests use.

**Command-line interface (Karim).** `python -m scs keygen | rotate | server | client`, with the chat commands `/register`, `/login`, `/certlogin`, `/msg`, `/users`, `/rekey`, `/history` and `/quit`. It asks before trusting a new server fingerprint.

## 5. Protocol

| Order | Message | Direction | Protected by |
|---|---|---|---|
| 1 | `HELLO {version, server_pub_pem, server_nonce}` | server to client | signed later in KEY_ACK |
| 2 | `KEY_EXCHANGE {wrapped_key, client_nonce}` | client to server | RSA-OAEP; signed in KEY_ACK |
| 3 | `KEY_ACK {signature}` | server to client | RSA-PSS over SHA-256 of messages 1 and 2 |
| 4 | `REGISTER`, `LOGIN`, `CERT_LOGIN_START` / `CERT_CHALLENGE` / `CERT_LOGIN` | both | AES-256-GCM from here on |
| 5 | `AUTH_OK {username, token}` or `AUTH_FAIL {reason}` | server to client | AES-256-GCM |
| 6 | `CHAT {token, to, text, sha256}`, `USERS`, `LOGOUT`, `REKEY` | client to server | AES-256-GCM + token |
| 7 | `BROADCAST {from, to, text, sha256, ts}`, `USERS`, `ERROR` | server to client | AES-256-GCM |

After the handshake each message travels as `{type: "ENC", seq, nonce, ct, tag}` with the AAD `SCS1|C2S|<seq>` or `SCS1|S2C|<seq>`.

**Errors** (shared in `scs/errors.py`): `IntegrityError` (a failed tag, signature or digest) closes the connection; `ProtocolError` (a malformed or out-of-order message) sends ERROR and closes it; `AuthenticationError` (wrong credentials, invalid token) sends AUTH_FAIL and keeps the connection, so the user can try again.

## 6. Main design decisions

| Decision | Reason | Alternative not taken |
|---|---|---|
| AES-256-GCM | Encryption and integrity in one step (AEAD) | CBC + HMAC: two steps, easy to combine wrongly |
| RSA key transport + signed transcript | Reuses the RSA module; three messages | Ephemeral Diffie-Hellman: forward secrecy, but outside the course modules |
| Trust on first use | No certificate authority is needed, as in SSH | A CA that signs the server key |
| Exact next sequence number | TCP never reorders, so any gap is an attack | IPsec-style sliding window |
| One sending thread and queue per client | A slow reader cannot block the others | Sending directly from the sender's thread |
| JSON frames with a length prefix | Readable in the demo; the size is known before reading | Newline-separated messages |
| Hop-by-hop encryption | Simple key management, the server checks every message | End-to-end encryption between users |
