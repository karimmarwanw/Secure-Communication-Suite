## Securing Internet Services

A cryptographic primitive protects data only when a protocol uses it correctly. This section reviews the threats to data in transit, the protocols that are the state of the art against them, and how the design of our internet services module relates to each.

### Threats to Data in Transit

Protocol security is usually analysed in the Dolev-Yao model [7], in which the attacker controls the network: they can read every message, and they can also change, delete, reorder, replay and inject messages, but they cannot break the cryptographic primitives themselves. The course separates *passive* attacks (eavesdropping and traffic analysis) from *active* attacks (masquerade, replay, modification of messages and denial of service) [10]. A secure channel must provide confidentiality against the passive attacker; integrity, freshness and authentication of the peer against the active one; and it should limit how much harm a misbehaving peer can do to the service.

### TLS 1.3

TLS 1.3 [1] is the protocol that protects most internet services, including HTTPS. Its handshake takes one round trip. The client and server exchange ephemeral (elliptic-curve) Diffie-Hellman key shares and random values; the server sends its certificate and a *CertificateVerify* message, which is a signature over the hash of all handshake messages so far (the *transcript*), and both sides finish with a MAC over the transcript. Because the signature covers the transcript, an attacker who changes any handshake message is detected.

Keys are derived with HKDF [3] from the shared secret and the transcript, separately for each direction. Application data is protected by an AEAD cipher such as AES-GCM [8], and each record's nonce is built from a per-direction sequence number, so a record that is replayed, reordered or dropped fails authentication. A long connection can change its keys with a *KeyUpdate* message, after which the sender derives the next traffic secret from the current one with HKDF. TLS 1.3 also removed the older RSA key transport, where the client encrypts a secret with the server's RSA key, because it offers no forward secrecy: whoever later obtains the server's private key can decrypt every recorded session.

### IPsec ESP and SSH

IPsec's Encapsulating Security Payload [2] authenticates a 32-bit (optionally 64-bit) sequence number in every packet. Because IP may deliver packets out of order, the receiver accepts any packet inside a sliding window of recent numbers (RFC 4303 requires a window of at least 32 and recommends 64) and rejects duplicates and packets older than the window.

SSH [4] authenticates servers without a certificate authority. The first time a client connects, it shows the server's key fingerprint and, once accepted, stores it in a *known_hosts* file; on later connections a different key produces a loud warning and the connection stops. This *trust on first use* (TOFU) model is simple to deploy, but the first connection is only as safe as the user's check of the fingerprint.

### Signal

Messaging applications such as Signal go further and encrypt end to end, so that even the server cannot read messages. The X3DH protocol [5] establishes a shared secret between two users from keys published on the server, and the Double Ratchet algorithm [6] derives a new key for every message. This gives forward secrecy and recovery after a key compromise, at the cost of considerably more key management on every client.

### Relation to Our Design

The internet services module follows the TLS 1.3 structure while reusing the RSA module that the specification asks for. The table below compares it with the protocols above; section 5.4 describes it in detail.

Table: Our design compared with TLS 1.3, SSH and Signal

| Property | TLS 1.3 [1] | SSH [4] | Signal [5], [6] | Our suite |
|---|---|---|---|---|
| Server authentication | Certificate from a CA, signature over the transcript | Host key, trust on first use | Identity keys, safety numbers | RSA-PSS signature over the transcript, trust on first use |
| Key establishment | Ephemeral (EC)DHE | Ephemeral DH | X3DH, then a ratchet | RSA-OAEP key transport + both sides' nonces |
| Key derivation | HKDF, one key per direction | Hash-based, one key per direction | HKDF chains | HKDF-SHA256, one key per direction |
| Message protection | AEAD (AES-GCM, ChaCha20-Poly1305) | AEAD or encrypt + MAC | AES + HMAC | AES-256-GCM |
| Replay and reordering | Sequence number in the nonce | Sequence number in the MAC | Message counters | Sequence number in the AAD, must be exactly the next one |
| Key refresh | KeyUpdate | Re-exchange | Every message | REKEY: HKDF chain, automatic every 1000 messages |
| Forward secrecy | Yes | Yes | Yes | No |
| Who can read messages | The two endpoints | The two endpoints | Only the users | The users and the server |

The main design decisions follow from this comparison:

- **Signed transcript.** As in TLS 1.3, the server signs a SHA-256 hash of every handshake message, so swapping the public key, a nonce or the wrapped session key is detected.
- **Trust on first use.** As in SSH, the client pins the server's fingerprint instead of relying on a certificate authority, which the project does not have. A changed key stops the connection before anything is sent.
- **AEAD with sequence numbers.** As in TLS records, every message is AES-256-GCM encrypted and its sequence number and direction are authenticated as additional data. Unlike ESP, no window is needed: TCP already delivers in order, so anything other than the next number can only be an attack.
- **Rekeying.** Like KeyUpdate, a REKEY message ends the use of the old key in one direction and the next key is derived with HKDF, so long sessions do not use one key forever.
- **RSA key transport.** This reuses the RSA-OAEP module and keeps the handshake to three messages, but it gives up forward secrecy, the same reason TLS 1.3 removed it. Replacing it with ephemeral Diffie-Hellman is the first item of future work.
- **Hop-by-hop, not end-to-end.** The server decrypts, checks and re-encrypts each message for its receiver. Signal-style end-to-end encryption would need users to exchange keys with each other and is outside the scope of the project.

For sending messages over TCP, the suite uses the length-prefixed framing that is standard in network protocols such as gRPC [11] and Kafka [12]: each message is preceded by its length in four bytes, so the receiver knows where a message ends and can refuse one that is too large before reading it.
