## Secure Communication Protocols

A protocol is usually analysed against an attacker who controls the network: they can read, change, delete, reorder, replay and inject messages, but cannot break the cryptographic primitives themselves [32]. The course distinguishes these *active* attacks from *passive* ones such as eavesdropping [1]. A secure channel must therefore keep messages secret, detect any change, reject old or reordered messages and authenticate the other side.

**TLS 1.3** [7] protects most internet services, including HTTPS. In its handshake, client and server exchange ephemeral Diffie-Hellman keys, and the server signs a hash of all handshake messages so far (the *transcript*), so any change to the handshake is detected. Keys are derived with HKDF [13], separately for each direction, and every record is protected with an authenticated cipher such as AES-GCM [6] whose nonce includes a sequence number, so replayed or reordered records fail. A *KeyUpdate* message lets a long connection change its keys. TLS 1.3 removed the older RSA key transport, because it has no forward secrecy: whoever later obtains the server's private key can decrypt recorded sessions.

**IPsec ESP** [33] protects against replay with an authenticated sequence number in every packet and a sliding window, because IP may deliver packets out of order. **SSH** [23] authenticates servers without a certificate authority: the client stores the server's key fingerprint on the first connection (*trust on first use*, TOFU) and refuses to continue if it changes later. **Signal** [34], [35] goes further with end-to-end encryption, so that even the server cannot read messages, and derives a new key for every message. @tab:protocols compares these protocols with our design.

Table: Our design compared with established protocols {#tab:protocols}

| Property | TLS 1.3 | SSH | Signal | Our suite |
|---|---|---|---|---|
| Server authentication | Certificate, signed transcript | Host key, TOFU | Identity keys | Signed transcript, TOFU |
| Key establishment | Ephemeral Diffie-Hellman | Ephemeral Diffie-Hellman | X3DH, then a ratchet | RSA-OAEP key transport |
| Message protection | AEAD (e.g. AES-GCM) | AEAD or encrypt + MAC | AES + HMAC | AES-256-GCM |
| Replay protection | Sequence number | Sequence number | Message counters | Sequence number |
| Forward secrecy | Yes | Yes | Yes | No |
| Who can read messages | The two endpoints | The two endpoints | Only the users | The users and the server |

Our design follows the structure of TLS 1.3 while reusing the RSA module required by the project. The server signs the handshake transcript as in TLS, the client pins the server's key as in SSH because the project has no certificate authority, and messages are protected with AES-256-GCM and sequence numbers as in TLS records. Because TCP already delivers data in order, the receiver accepts only the exact next sequence number instead of a window. Keys are refreshed like KeyUpdate. The main trade-off is RSA key transport: it keeps the handshake simple and uses our own RSA module, but it gives no forward secrecy. In addition, the server decrypts and re-encrypts each message, so unlike Signal the server can read messages.
