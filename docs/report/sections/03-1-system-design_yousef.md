## System Design

The design was written in Phase 1, before any code, and is kept in the repository as `docs/design.md`. This section summarises it: the requirements, the key components of the suite, the cryptographic techniques and the main functions of each module, and the attackers the suite is designed against.

### Requirements

The functional requirements follow the six user stories of the project description. A user can register with a username, a password and optionally an RSA public key; log in with the password or by signing a challenge with the private key; send a message to one online user or to everyone online; list who is online; log out; change the channel keys on request; and read their encrypted chat history. An administrator can generate and rotate the server's key pair, and a client warns and stops when a server's key changes. A `--verbose` option shows the cryptography at work, and `--tamper` shows that a changed message is rejected.

The non-functional requirements are:

- **Security:** AES-256-GCM for all traffic after the handshake, RSA keys of at least 2048 bits, OAEP and PSS with SHA-256, and no password, private key or session token ever stored or sent in plain text.
- **Reliability and availability:** an error in one connection closes only that connection, and limits on frame size, message length, handshake time, the number of connections and the number of waiting messages stop one client from exhausting the server.
- **Portability:** Python 3.11 or newer with pycryptodome as the only cryptographic library, on Windows, macOS and Linux.
- **Maintainability:** every public function documented, at least 85% test coverage, and all tests run automatically on every change.

### Key Components

The suite is one Python package, `scs`, shown in @fig:architecture. It has four sub-packages: `scs/crypto` with the cryptographic primitives, `scs/keymgmt` with key storage, key exchange and certificates, `scs/auth` with passwords, user accounts, sessions and certificate login, and `scs/net` with the network protocol, the server, the client and the encrypted chat log. A command-line interface (`python -m scs`) starts the server or a client and generates or rotates keys. At run time there are two programs. The server holds its private key and the user database; each client holds the fingerprints of the servers it knows and its own chat history. Everything they store is kept in a `data/` folder that is never committed to Git.

### Cryptographic Techniques and Module Functions

@tab:modules lists, for each module, its main functions and the techniques it uses. All random values (keys, nonces, salts, challenges and tokens) come from the operating system's secure generator, through Python's `secrets` module or pycryptodome's `get_random_bytes`.

Table: The modules, their main functions and the cryptographic techniques they use {#tab:modules}

| Module | Main functions | Techniques |
|---|---|---|
| Block cipher (`symmetric.py`, `worker.py`) | `encrypt`, `decrypt`, `encrypt_file`, `decrypt_file`, `EncryptionWorker` | AES-256-GCM, a new random 12-byte nonce per message, 16-byte tag, associated data |
| Hashing (`hashing.py`) | `sha256`, `sha256_file`, `verify_sha256`, `hmac_sha256`, `verify_hmac` | SHA-256, HMAC-SHA256, constant-time comparison |
| Public key (`asymmetric.py`) | `generate_rsa_keypair`, `rsa_encrypt`, `rsa_decrypt`, `sign`, `verify_signature`, `fingerprint`, `hybrid_encrypt` | RSA-2048, OAEP and PSS with SHA-256 |
| Key management (`keystore.py`, `exchange.py`, `certificates.py`) | `KeyStore` (save, load, rotate), `KnownHosts` (check, remember), `wrap_session_key`, `derive_channel_keys`, `issue_certificate`, `verify_certificate` | PKCS#8 files encrypted with scrypt and AES-256-CBC, HKDF-SHA256, SHA-256 fingerprints, PSS-signed certificates |
| Authentication (`passwords.py`, `userstore.py`, `sessions.py`, `cert_auth.py`) | `hash_password`, `verify_password`, `UserStore.authenticate`, `SessionManager.issue`, `verify_challenge` | PBKDF2-HMAC-SHA256 with 600,000 iterations and a 16-byte salt, random 256-bit tokens, RSA-PSS challenge-response |
| Internet services (`scs/net/`) | `client_handshake`, `server_handshake`, `SecureChannel`, `ChatServer`, `ChatClient`, `EncryptedChatLog` | signed handshake transcript, sequence numbers, one key per direction, rekeying with HKDF |

### Threat Model

The assets are the message contents, the users' passwords, the private keys, the session tokens, the chat history and the availability of the service. The server and the users' own computers are trusted, the cryptographic primitives are assumed to be secure, and side-channel attacks on the machines are out of scope. @tab:threats lists the attackers the suite is designed against.

Table: The attackers the suite is designed against {#tab:threats}

| Attacker | Can | Main defences |
|---|---|---|
| Eavesdropper on the network | Read every byte sent | AES-256-GCM after the handshake; the password is sent only inside the encrypted channel |
| Man in the middle | Change, replay, reorder and inject messages; pretend to be the server | GCM tags, sequence numbers, one key per direction, the server's signature over the handshake, the pinned server key |
| Thief of the user database | Guess passwords offline | Salted PBKDF2 with 600,000 iterations; session tokens stored only as hashes |
| Thief of the disk | Read key files and chat logs | Private keys encrypted with a password (scrypt); chat log encrypted with AES-GCM |
| Malicious client | Send huge or malformed data, guess passwords, read slowly | Size limits, timeouts, lockout after 5 failed logins, slow clients disconnected |

Three risks remain by design: a man in the middle present on a client's very first connection is trusted, there is no forward secrecy, and the server can read the messages it forwards. They are discussed with the other limitations at the end of the report.
