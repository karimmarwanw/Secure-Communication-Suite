### P4-Q3: How does the suite secure internet services?

**Short answer.** The suite protects every TCP connection of the chat service: an authenticated handshake gives each connection fresh keys, every message is encrypted and authenticated with AES-256-GCM and numbered against replay, users must log in inside the encrypted channel, and limits stop one client from harming the others. Data at rest (passwords, private keys and chat history) is stored only in protected form.

**Data in transit.** The table below lists each attack an active attacker can try against the connection, what stops it, and the automated test that performs the attack. Each test fails if its defence is removed: to check this, the defences were removed one at a time in a copy of the code (mutation testing). Of more than 40 deliberate defects, the tests caught all but one, a check that only matters on Linux, where the continuous integration runs.

Table: Attacks on data in transit and how they are stopped

| Attack | Defence | Result | Test file |
|---|---|---|---|
| Read the traffic | AES-256-GCM after the handshake; passwords are only sent inside it | Only ciphertext is seen | `test_attacks.py` |
| Change a bit of a message | GCM tag | `IntegrityError`, connection closed | `test_secure_channel.py` |
| Replay, reorder or drop a message | Sequence number must be exactly the next one | `ProtocolError` | `test_secure_channel.py` |
| Change the sequence number | It is part of the AAD, covered by the tag | `IntegrityError` | `test_secure_channel.py` |
| Send a message back to its sender (reflection) | One key per direction; direction in the AAD | `IntegrityError` | `test_secure_channel.py` |
| Fake server with its own key | Fingerprint differs from the pinned one | Warning, nothing sent | `test_handshake.py` |
| Fake server that copies the real public key | Cannot sign KEY_ACK without the private key | `IntegrityError`, not remembered | `test_handshake.py` |
| Change a nonce or the wrapped key | KEY_ACK signs both handshake messages | `IntegrityError` | `test_handshake.py` |
| Force an old protocol version | Version must be `SCS1` | `ProtocolError` | `test_handshake.py` |
| Chat without logging in | Every request needs a valid session token | AUTH_FAIL | `test_chat_e2e.py` |
| Pretend to be another user | The sender's name comes from the token, not the message | Name ignored | `test_server.py` |
| Wrong SHA-256 digest | `verify_sha256` on the server and the receiver | `IntegrityError` | `test_server.py` |
| Keep receiving after the login expired | Tokens are checked again before each delivery | Nothing delivered | `test_server.py` |
| Guess passwords or log in with the wrong key | Same error for every failure, lockout, signed single-use challenge | AUTH_FAIL | `test_chat_e2e.py` |

The receiving side of the secure channel performs its checks in a fixed order, and moves its counter forward only after all of them pass, so a rejected frame never disturbs the real next one (from `scs/net/secure_channel.py`, shortened):

```
frame = recv_frame(self.sock)
if frame.get("type") != "ENC":                    # 1. shape
    raise ProtocolError(...)
seq = frame.get("seq")
if seq != self.recv_seq + 1:                      # 2. order: replay, reorder, drop
    raise ProtocolError(f"bad seq: expected {self.recv_seq + 1}, got {seq}")
blob = EncryptedBlob.from_dict(...)               # 3. tag, also over seq and direction
plaintext = decrypt(self.recv_key, blob, aad=_aad(self.recv_dir, seq))
msg = json.loads(plaintext.decode("utf-8"))       # 4. a JSON object
if not isinstance(msg, dict):
    raise ProtocolError("decrypted message must be a JSON object")
self.recv_seq = seq                               # move forward only after every check
return msg
```

**Rekeying.** Following TLS 1.3 KeyUpdate, either side can send a REKEY message as the last message under its current key; both sides then derive the next key for that direction with HKDF. This happens automatically every 1000 messages and on the `/rekey` command, so one key never protects an unlimited amount of data, and an old key cannot be computed from a newer one. The tests check that messages keep flowing after a manual rekey, after an automatic one, when both sides rekey at the same time and while other threads are sending.

**Data at rest.** The service also protects what it stores, using the other members' modules:

Table: Data at rest and its protection

| What is stored | Protection | Module (owner) |
|---|---|---|
| User passwords | PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte random salt per user; never stored in plain text | Authentication (Karim) |
| Private keys | PKCS#8 file encrypted with the owner's password (scrypt, then AES-256-CBC) | Key management (Yousef) |
| Pinned server keys | SHA-256 fingerprints in a known-hosts file | Key management (Yousef) |
| Session tokens | 256-bit random tokens; the server keeps only their SHA-256 hash; valid for one hour | Authentication (Karim) |
| Chat history | Each line encrypted with AES-GCM under a key derived from the user's password with PBKDF2 | Chat log (Mohammed) |

**Availability.** A misbehaving client must not be able to stop the service for others. The server therefore limits each connection: frames are at most 1 MiB and are refused before they are read, a message has at most 10,000 characters, the handshake must finish within 10 seconds, at most 100 connections are served at once, and every client has its own sending thread and queue. A client that stops reading is disconnected when 100 messages are waiting for it, while the other users continue normally.

**Hardening found by review and testing.** Code review and testing found several defects in the integrated system. Each was reproduced first, then fixed with a test that fails without the fix:

- **Hostile JSON.** A number with thousands of digits or deeply nested brackets raised the wrong exception type, which could skip the server's error handling. All parsing now turns these into `ProtocolError`, and every handshake field must be a string, so a deeply nested value can never reach the transcript hash.
- **Padded digest.** The digest check accepted a digest padded with spaces, and the server copied the sender's digest into every broadcast. One message could therefore make every broadcast exceed the frame limit and disconnect all users. The server now sends a digest it computes itself.
- **Expired logins.** A user whose token had expired or been revoked still received messages. Tokens are now checked again before every delivery.
- **No connection limit.** Silent connections each held a thread. The server now refuses connections beyond 100.
- **Slow users on Windows.** On Windows, closing a socket does not wake a thread that is waiting to read from it, so a disconnected slow user stayed in the list of online users forever. The server now removes the user itself before closing the connection, and the test also runs in a mode that behaves like Windows, so the continuous integration on Linux catches the defect too.

**Limits of the protection.** The suite does not protect against everything, and these limits are stated openly:

- The encryption is hop-by-hop, not end-to-end: the server decrypts and re-encrypts each message, so the server must be trusted.
- RSA key transport gives no forward secrecy: an attacker who records traffic and later steals the server's private key can decrypt it.
- Trust on first use cannot detect an attacker who is present on the very first connection, before the fingerprint is pinned.
- One client can open all 100 connections, because there is no limit per network address.
