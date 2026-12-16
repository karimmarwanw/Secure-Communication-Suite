## Key Management and Authentication

### Key Management Module

The key management module, `scs/keymgmt/`, decides how every key in the suite is created, stored, sent and replaced. @tab:keys gives an overview.

Table: The keys of the suite and how they are protected {#tab:keys}

| Key | Created | Kept | Protected by |
|---|---|---|---|
| Server key pair (RSA) | `keygen`, or on the server's first start | `data/keys/server.pem` and `server.pub.pem` | Password-encrypted PKCS#8 (scrypt, AES-256-CBC) |
| User key pair (RSA, for certificate login) | `keygen --name <user>` on the user's computer | `data/keys/<user>.pem` | The same; the private key never leaves the client |
| Session key | 32 random bytes, new for every connection | Memory only | RSA-OAEP while it is sent |
| Channel keys | HKDF from the session key and both nonces | Memory only | Replaced on every rekey |
| Server fingerprints | On the first connection to a server | `data/known_hosts.json` on the client | Compared on every connection |

**Storage.** `KeyStore` saves each private key as an encrypted PKCS#8 file. The key that encrypts the file is derived from the owner's password with scrypt. Older pycryptodome versions use a scrypt cost eight times lower than the current OWASP recommendation, so the parameters are set explicitly to N = 2^17, r = 8 and p = 1 [21], [27]. Opening a key therefore takes about 0.2 seconds, which a user does not notice but which makes each password guess on a stolen file expensive. A wrong password, or a damaged file, raises `KeyStoreError`. Files are first written to a temporary file and then renamed, so a crash or a full disk never leaves a half-written key, and key names may contain only letters, digits, `-` and `_`, so a name cannot point outside the key folder.

**Distribution.** The session key is sent with hybrid encryption. The client creates 32 random bytes (`create_session_key`) and encrypts them with the server's public key (`wrap_session_key`, RSA-OAEP); the server decrypts them and refuses anything that is not exactly 32 bytes long (`unwrap_session_key`). Both sides then compute two AES-256 keys, one per direction, with HKDF-SHA256 [13] (`derive_channel_keys`). The client's and the server's random nonces are the HKDF salt, so every connection gets new channel keys, and a message recorded in one connection is useless in another.

**Authenticating the server's key.** A public key received over the network could come from a man in the middle, and the suite has no certificate authority. The client therefore uses trust on first use, as SSH does [23]. `KnownHosts` stores one fingerprint per server address and answers `new`, `match` or `mismatch`. On `mismatch` the handshake stops with a warning before the client has sent anything. On `new` the user is asked to confirm the fingerprint, and it is saved only after the server has signed the handshake, so a fake server that merely copied the real public key is never remembered. A damaged known-hosts file raises an error instead of being treated as empty; otherwise an attacker could erase every saved fingerprint by corrupting the file.

**Rotation.** `rotate_keypair` first opens the old key, which proves that the caller knows the password, then generates a new key and moves the old files to an `archive/` folder with the time of the rotation in their names. Clients then get the `mismatch` warning. The command-line client continues only if the user answers that they know the key was rotated, which they should check with the administrator, and the new fingerprint is saved only after the server proves that it owns the new key.

**Certificates.** `issue_certificate` creates a small certificate: a JSON object with the user's name, public key, start and end dates, and the fingerprint of the signing key, signed with RSA-PSS. The fields are sorted before signing, so the same certificate always gives the same bytes. `verify_certificate` checks the shape of the certificate, its issuer and its signature before it looks at the dates, so changing any field, including the expiry date, raises `IntegrityError`, and only an unchanged certificate that has expired raises `AuthenticationError`. The certificate login of the current version uses the public key saved at registration; signed certificates are ready for a version with a certificate authority.

Attack tests over real network connections confirm the design: a server whose key changed is refused before the client sends a single byte, a fake server holding a copy of the real public key fails the handshake and is not remembered, and neither the password nor the session token can be found in the recorded traffic, even after every base64 field is decoded. Each defence was also removed in a copy of the code to confirm that its test then fails.

### Authentication Module

The authentication module, `scs/auth/`, decides who is allowed to use the chat and under which name. It implements two login mechanisms, a password and a challenge-response with the user's RSA key, and after either of them it hands out a session token that every later request must carry. The server never deals with passwords, keys or tokens itself: it passes every REGISTER, LOGIN, CERT_LOGIN_START and CERT_LOGIN message to `AuthHandlers.handle` and sends back the reply. All of this happens after the handshake, inside the encrypted channel (@fig:handshake), so neither a password nor a token is ever visible on the network.

**Registration.** A username must have 3 to 32 letters, digits or underscores, and a password at least 8 characters with at least one letter and one digit (`check_password_policy`). `hash_password` then draws a new 16-byte salt from `secrets` and runs PBKDF2-HMAC-SHA256 with 600,000 iterations from Python's `hashlib`. The result is stored as one self-describing string, `pbkdf2_sha256$600000$<salt>$<hash>`, so the iteration count can be raised later without breaking old accounts. Hashing one password takes about 45 ms on our test laptop (measured with `scripts/benchmark.py`), against 7.5 ms with 100,000 iterations. `UserStore` keeps the users in `data/users.json`: for each user the hash, the creation time, the number of failed logins, the end of a lockout and, optionally, an RSA public key for certificate login. The hash is computed before the store's lock is taken, so a slow registration does not block other users, and every change is written to a temporary file that then replaces the real one, as `KeyStore` does for keys.

**Password login.** `UserStore.authenticate` recomputes the hash with the stored salt and iteration count and compares it in constant time (`hmac.compare_digest`). It is written so that a failed login tells an attacker nothing (shortened from `scs/auth/userstore.py`):

```
if stored_hash is None:        # unknown user: same time anyway
    verify_password(password, self._get_dummy_hash())
    raise AuthenticationError(INVALID_CREDENTIALS)
# hash even if locked, so the timing stays the same
ok = verify_password(password, stored_hash)
with self._lock:
    if self._is_locked(record, time.time()):  # refuse all
        raise AuthenticationError(INVALID_CREDENTIALS)
    if ok:
        record["failed_attempts"] = 0
        return
    record["failed_attempts"] += 1
    if record["failed_attempts"] >= MAX_FAILED_LOGINS:  # 5
        record["locked_until"] = time.time() + LOCKOUT_SECONDS
```

An unknown username, a wrong password and a locked account all give the same message, "Invalid username or password", and take the same time, because an unknown user is checked against a dummy hash and a locked account is still hashed. After 5 failed logins in a row the account is locked for 5 minutes, which limits an online attacker to about 1,440 guesses a day; the counter lives in the user file, so opening a new connection for every guess does not reset it.

**Certificate login.** A user who wants to log in without a password first creates a key pair on their own computer (`python -m scs keygen --name <user>`); the private key is saved by `KeyStore`, encrypted with a password, and the public key is attached to the registration. Login is then the challenge-response of @fig:certlogin. The server's `ChallengeStore` issues 32 random bytes and keeps them for at most 60 seconds. The client signs the message `SCS-LOGIN|<username>|<challenge>` with RSA-PSS (`sign_challenge`), and the server verifies it with the public key saved for that user (`verify_challenge`). The prefix binds the signature to this purpose, so a login signature can never be passed off as a handshake signature or anything else the same key might sign, and the username binds it to one account. The challenge is removed on the first attempt, whether that attempt succeeds or not, so a recorded CERT_LOGIN cannot be replayed. For an unknown user, or a user without a public key, the server still answers with a random challenge that it does not store, so the reply does not reveal which accounts exist.

![Certificate login: challenge-response with the user's RSA key](../../diagrams/certlogin.png){#fig:certlogin}

The two mechanisms differ in what an attacker can steal. A password crosses the network (encrypted) at every login, and the server keeps a hash from which it could be guessed; a certificate login sends only a signature that is useless after one try, and the server keeps only a public key. In exchange, certificate login needs the user's key file on the computer they log in from.

**Sessions.** After either login, `SessionManager.issue` creates a token with `secrets.token_urlsafe(32)`, 256 random bits written as 43 characters, and returns it in AUTH_OK. The server keeps only the SHA-256 hash of each token, so a memory dump does not hand out working tokens. A token expires one hour after it is issued, however often it is used, and LOGOUT revokes it. Every CHAT, USERS and LOGOUT request must carry a valid token: `validate` returns the username behind it, which is the name the server uses as the sender, and any missing, made-up, expired or revoked token gets AUTH_FAIL. The handlers never raise an error on bad input from the network; a field of the wrong type simply gives AUTH_FAIL, so one malformed message cannot stop a server thread.

The tests of this module are described in the section on testing. Three of the attack tests are aimed at it over real network connections: chatting without logging in, guessing a password until the account is locked, and using an expired token.
