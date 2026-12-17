## Integration and Secure Communication

The internet services module is where all the modules come together. It is built as a stack of layers, shown in @fig:architecture: framing sends messages over TCP, a secure channel encrypts each message, a handshake sets up the keys, and a server and a client use them to run the chat. Each layer calls the other modules only through the functions agreed at the start of the project, so no module depends on how another one works inside.

![Architecture of the suite: the networking stack and the modules it uses](../../diagrams/architecture.png){#fig:architecture}

@tab:integration shows where each module is used.

Table: Where each module is used {#tab:integration}

| Purpose | Functions used | Module (owner) |
|---|---|---|
| Store and load the server's RSA key | `KeyStore.get_or_create` | Key management (Yousef) |
| Pin the server's key | `fingerprint`, `KnownHosts` | Key management (Yousef) |
| Send the session key | `wrap_session_key`, `unwrap_session_key` (RSA-OAEP) | Key management (Yousef) |
| Prove the server's identity | `sign`, `verify_signature` (RSA-PSS), `sha256` | Public key (Yousef), hashing (Mohammed) |
| Derive the channel keys | `derive_channel_keys` (HKDF-SHA256) | Key management (Yousef) |
| Encrypt every message | `encrypt`, `decrypt` (AES-256-GCM) | Block cipher (Mohammed) |
| Check message integrity | `sha256_hex`, `verify_sha256` | Hashing (Mohammed) |
| Register, log in, check every request | `AuthHandlers`, `SessionManager` | Authentication (Karim) |
| User commands and chat history | command-line interface, `EncryptedChatLog` | Karim, Mohammed |

### Handshake

Before any password or message is sent, the client and the server run the three-message handshake in @fig:handshake. The server sends its RSA public key and a random nonce (HELLO). The client compares the key's fingerprint with the one it saved on an earlier connection and stops at once if a known server's key has changed. It then sends a random 32-byte session key, encrypted with the server's key using RSA-OAEP, together with its own nonce (KEY_EXCHANGE). The server replies with an RSA-PSS signature over a SHA-256 hash of both messages (KEY_ACK). This proves that the server owns the private key and that nobody changed the handshake. Finally, both sides use HKDF to derive two AES-256 keys from the session key and the nonces, one for each direction.

![The handshake, followed by login and chat inside the encrypted channel](../../diagrams/handshake.png){#fig:handshake}

### Secure Channel

After the handshake, every message is encrypted with AES-256-GCM using a new random nonce. Each message carries a sequence number, and the number and the direction (client to server or server to client) are included in the authenticated data of GCM. The receiver checks each message in a fixed order and only moves its counter forward when all checks pass (shortened from `scs/net/secure_channel.py`):

```
seq = frame.get("seq")
if seq != self.recv_seq + 1:                      # replayed, reordered or dropped
    raise ProtocolError(f"bad seq: expected {self.recv_seq + 1}, got {seq}")
plaintext = decrypt(self.recv_key, blob, aad=_aad(self.recv_dir, seq))  # GCM tag
msg = json.loads(plaintext.decode("utf-8"))
self.recv_seq = seq                               # only after every check passed
```

A changed message fails the GCM tag, an old or reordered message has the wrong number, and a message sent back to its sender fails because each direction has its own key. To avoid using one key for too long, either side can send a REKEY message, after which the next key is derived from the current one with HKDF, similar to TLS 1.3 KeyUpdate. This happens automatically every 1000 messages and on the `/rekey` command.

### Server and Client

The server handles each client in its own thread, and messages to a client are sent by a separate thread through a queue, so a slow client cannot block the others. Users log in inside the encrypted channel, and every later request must carry a valid session token; the sender's name is always taken from the token, never from the message. The server checks each message against its SHA-256 digest before forwarding it to the receiver, where it is encrypted again with the receiver's own key. To limit abuse, a frame may be at most 1 MiB, a message at most 10,000 characters, the handshake must finish within 10 seconds, and at most 100 clients can be connected. The client library is used by the command-line interface and by the tests.

### Protection Against Network Attacks

@tab:attacks lists the attacks on the network connection and the test that performs each one. To make sure the tests really detect a problem, each defence was removed in a copy of the code and the matching test was checked to fail.

Table: Attacks on the connection and how they are stopped {#tab:attacks}

| Attack | Defence | Test |
|---|---|---|
| Reading the traffic | AES-256-GCM; the password is only sent after the handshake | `test_attacks.py` |
| Changing a message | GCM authentication tag | `test_secure_channel.py` |
| Replaying or reordering a message | Sequence number in the authenticated data | `test_secure_channel.py` |
| Sending a message back to its sender | One key per direction | `test_secure_channel.py` |
| A fake server with its own key | Saved fingerprint does not match | `test_handshake.py` |
| A fake server with a copy of the real key | Cannot sign the handshake | `test_handshake.py` |
| Changing the handshake messages | The server signs the whole handshake | `test_handshake.py` |
| Chatting without logging in | Valid session token required | `test_chat_e2e.py` |
| Pretending to be another user | Sender's name taken from the token | `test_server.py` |

Data stored by the suite is protected by the other modules: passwords are stored as salted PBKDF2 hashes, private keys are saved encrypted with a password, session tokens are kept only as hashes, and the chat history is encrypted with AES-GCM.

Testing the integrated system also found several problems, which were fixed. A digest padded with spaces could make every forwarded message too large and disconnect all users, so the server now computes the digest itself. Users whose login had expired still received messages, so tokens are now checked before every delivery. On Windows, a slow user who had been disconnected stayed in the list of online users, because closing a connection there does not wake the thread waiting on it; the server now removes the user directly. Also on Windows, the ERROR that the server sends before it closes a connection was lost when the client had already sent another message: closing a socket that still holds unread data resets the connection, and Windows then throws away the data the client has not read yet. The server now reads what is left before it closes the connection.
