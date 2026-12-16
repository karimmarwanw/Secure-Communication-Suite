## Phase 4: Integration and Testing

The deliverable of the fourth phase is the fully integrated suite with its test cases and test results. This section answers the three questions of the phase: how the modules are integrated (P4-Q1), what types of tests were conducted (P4-Q2) and how the suite secures internet services (P4-Q3).

### P4-Q1: How are the different modules integrated into the Secure Communication Suite?

**Short answer.** The networking layer is where the modules meet: a stack of framing, an encrypted channel, a handshake, a server and a client, each of which calls the other modules only through function interfaces that the team agreed before coding. A chat message therefore passes through all four members' code, and no module needs to know how another works inside.

**Layered architecture.** @fig:architecture shows the layers. Each layer uses only the one below it and the modules beside it: the handshake uses the RSA and key management module, the secure channel uses the block cipher, the server uses the authentication module and the hashing module, and the command-line interface is built on the client and the encrypted chat log.

![Architecture of the suite: the networking stack (left) and the modules it calls (right)](../../diagrams/architecture.png){#fig:architecture}

**A contract before code.** The team wrote the signature and expected behaviour of every public function into the project plan before implementing them, together with two shared files: `errors.py`, which defines one exception per kind of failure (for example `IntegrityError` for any failed tag or signature check), and `config.py`, which holds the shared constants such as key sizes and limits. Each module was then built and unit-tested on its own and merged through a reviewed pull request. The table below lists where each module is used.

Table: Where each module is used in the running suite

| Step | Function used | Module (owner) | Called from |
|---|---|---|---|
| Load or create the server key | `KeyStore.get_or_create` | Key management (Yousef) | `ChatServer.__init__` |
| Pin the server key | `fingerprint`, `KnownHosts.check` / `remember` | Key management (Yousef) | `client_handshake` |
| Send the session key | `create_session_key`, `wrap_session_key`, `unwrap_session_key` (RSA-OAEP) | Key management (Yousef) | both handshake sides |
| Prove the server's identity | `sign`, `verify_signature` (RSA-PSS), `sha256` | Public key (Yousef), hashing (Mohammed) | `KEY_ACK` |
| Derive the channel keys | `derive_channel_keys` (HKDF-SHA256) | Key management (Yousef) | both handshake sides |
| Encrypt every message | `encrypt`, `decrypt` (AES-256-GCM) | Block cipher (Mohammed) | `SecureChannel` |
| Check message integrity | `sha256_hex`, `verify_sha256` | Hashing (Mohammed) | `send_chat`, server, `receive_loop` |
| Register and log in | `AuthHandlers.handle` (PBKDF2, lockout, challenge-response) | Authentication (Karim) | `ChatServer._handle` |
| Authorise every request | `SessionManager.validate` / `revoke` | Authentication (Karim) | `ChatServer._handle` |
| Sign a login challenge | `sign_challenge` | Authentication (Karim) | `login_with_certificate` |
| Keep the chat history | `EncryptedChatLog` (PBKDF2 + AES-GCM) | Chat log (Mohammed) | command-line interface |
| Commands, `--verbose`, `--tamper` | `scs/__main__.py` on `ChatClient` | Interface (Karim) | the user |

**The handshake.** Before any password or message is sent, client and server run the three-message handshake of @fig:handshake. The server sends its public key and a 32-byte random nonce (HELLO). The client checks the key's fingerprint against its known hosts and stops if the key of a known server has changed. It then sends a fresh 32-byte session key encrypted with RSA-OAEP, together with its own nonce (KEY_EXCHANGE). The server answers with an RSA-PSS signature over a SHA-256 hash of both messages (KEY_ACK). Only when that signature is valid does the client remember a new server, and both sides derive two AES-256 keys with HKDF, one for each direction.

![The handshake, followed by login and chat inside the encrypted channel](../../diagrams/handshake.png){#fig:handshake}

The core of the client side shows how the modules of three members are combined (from `scs/net/protocol.py`, shortened):

```
fp = fingerprint(server_key)                               # Yousef
trust = known_hosts.check(host, port, fp)                  # Yousef: TOFU
if trust == "mismatch":
    raise ProtocolError(f"WARNING: THE KEY OF {host}:{port} HAS CHANGED! ...")
session_key = create_session_key()                         # Yousef
key_exchange = {"type": KEY_EXCHANGE, "client_nonce": _b64e(client_nonce),
                "wrapped_key": _b64e(wrap_session_key(server_key, session_key))}
send_frame(sock, key_exchange)                             # Adam: framing
signature = _bytes_field(_recv_message(sock, KEY_ACK), "signature")
if not verify_signature(server_key, _transcript_hash(hello, key_exchange), signature):
    raise IntegrityError("the server could not prove that it owns its key")
if trust == "new":                          # only now: a public key alone proves nothing
    known_hosts.remember(host, port, fp)
c2s, s2c = derive_channel_keys(session_key, client_nonce, server_nonce)  # HKDF
return SecureChannel(sock, send_key=c2s, recv_key=s2c, is_server=False)  # Mohammed's AES
```

**The secure channel.** After the handshake, every message is a JSON object encrypted by `SecureChannel` and sent as one frame: a four-byte big-endian length followed by the JSON shown below, at most 1 MiB. The additional authenticated data (AAD) is not sent; both sides rebuild it.

Table: One encrypted frame on the wire

| Field | Content |
|---|---|
| `type` | always `"ENC"` |
| `seq` | 1, 2, 3, ... counted separately in each direction |
| `nonce` | 12 random bytes, new for every message (base64) |
| `ct` | AES-256-GCM ciphertext of the message (base64) |
| `tag` | 16-byte GCM tag over the ciphertext and the AAD (base64) |
| AAD (not sent) | `SCS1\|C2S\|<seq>` or `SCS1\|S2C\|<seq>` |

**The path of one message.** When Adam sends "hi" to Karim, the members' code runs in this order:

1. The client builds `CHAT {token, to: "karim", text: "hi", sha256}`, with the digest from the hashing module.
2. The secure channel encrypts it with AES-256-GCM under the client-to-server key, with the next sequence number in the AAD, and frames it.
3. The server's channel checks the frame's shape, that the sequence number is exactly the next one, the GCM tag, and that the plaintext is a JSON object.
4. The session manager turns the token into the sender's name. A `from` field written by the client is never trusted.
5. The server checks the text against its SHA-256 digest and the 10,000-character limit.
6. The server builds a BROADCAST with its own digest and a timestamp and puts it in the receiver's queue.
7. The receiver's sending thread encrypts it again, under the server-to-client key of Karim's connection.
8. Karim's client decrypts it, checks the sequence number, the tag and the digest, and passes it to the interface.

**Errors across modules.** Because every module raises the shared exceptions, the server can react to a failure without knowing where it came from: an `IntegrityError` (failed tag, signature or digest) closes the connection, a `ProtocolError` (malformed or out-of-order message) sends an ERROR and closes it, and an `AuthenticationError` (wrong password, invalid token) sends AUTH_FAIL and keeps the connection open so the user can try again.

**Integration testing.** Integration was verified with real TCP sockets, not simulations: a test fixture starts a real `ChatServer` on a free port in a background thread, with its own key store and user store, and real clients connect to it. Section 6.1 gives the totals; the networking tests are 25 handshake tests, 36 server tests, 21 client tests and 11 end-to-end chat tests in which three users register, log in with a password or a key, chat, rekey and log out. The same fixture is used by the command-line interface tests and the attack tests of the other members.
