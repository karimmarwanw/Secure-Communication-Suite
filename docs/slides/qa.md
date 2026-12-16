# Likely questions and answers

Karim collects. Add the questions you expect about your module, with a short answer.
The 21 below are the most likely ones for the whole project; the name after each question is who answers it first. 30% of the presentation mark is for answering questions, so everyone should read all of them.

## The whole project

**1. In one minute, what did you build? (anyone)**
A chat application where users register, log in and send messages through a server. Every connection starts with a handshake that agrees on fresh keys and proves the server's identity; after that, every message is AES-256-GCM encrypted and numbered. Passwords, private keys and the chat history are stored only in protected form. 565 automated tests check it, including attacks.

**2. How are the modules integrated? (Adam, P4-Q1)**
Through the networking layer. The handshake uses Yousef's RSA, key storage and HKDF; the secure channel uses Mohammed's AES-GCM; the server uses Karim's login handlers and sessions and Mohammed's SHA-256. Each module is called only through the function signatures agreed in PLAN.md, so nobody needed to know another module's internals.

**3. What types of tests did you run? (Karim, P4-Q2)**
Unit tests per module, known-answer tests (NIST and RFC vectors), negative tests (wrong key, tampered data, wrong password), integration tests over real sockets, attack tests with a man in the middle, mutation checks (break the code on purpose and confirm a test fails), and CI on every push. 565 tests, 95% coverage.

**4. What does your suite NOT protect against? (anyone)**
It is not end-to-end encrypted, so the server can read messages. There is no forward secrecy, because the session key is sent with RSA: a stolen server key decrypts recorded traffic. The first connection to a server is trusted blindly (TOFU). Say this before they ask.

## Block cipher and hashing (Mohammed)

**5. Why AES-GCM and not AES-CBC?**
GCM is authenticated encryption: it gives secrecy and integrity in one step. CBC alone gives no integrity and needs a separate HMAC done in the right order, or it is open to padding-oracle attacks.

**6. What goes wrong if a GCM nonce is reused, and what was wrong with the skeleton code?**
With the same key, two ciphertexts reveal the XOR of their plaintexts, and the authentication key can be recovered, so tags can be forged. The skeleton reused one cipher object for every message; our worker makes a new cipher and a new random 12-byte nonce for each message.

**7. How does hashing ensure integrity?**
Each chat message carries its SHA-256 digest; the server and the receiver recompute it and compare in constant time, so a change in the text is detected. Inside the channel the GCM tag already protects every frame; the digest is a second check and the "hashing" user story.

## Public key and key management (Yousef)

**8. Why RSA-OAEP and PSS, and not textbook RSA?**
Textbook RSA is deterministic and malleable. OAEP adds random padding, so the same key encrypts differently every time, and chosen-ciphertext tricks fail. PSS is the provably secure padding for signatures. Both use SHA-256, with keys of at least 2048 bits.

**9. How are keys distributed and stored safely?**
The session key travels encrypted with the server's RSA key (OAEP), and both sides derive two channel keys from it with HKDF. Private keys are stored as PKCS#8 files encrypted with the owner's password (scrypt + AES-256-CBC). Clients pin the server's fingerprint, and key rotation archives the old key.

**10. The server sends its public key in plain text. Isn't that dangerous?**
No. A public key is meant to be public: it can only encrypt and check signatures. Decrypting and signing need the private key, which never leaves the server. The real danger is a *fake* key from a man in the middle, and that is what the fingerprint check and the server's signature stop. The client also refuses any key under 2048 bits.

**11. What is a fingerprint, and what happens on the very first connection?**
A fingerprint is a short "ID card" of a key: the first 16 bytes of the SHA-256 of the public key, shown as hex. On the first connection the client shows it and asks "Trust this server?", then remembers it, like SSH does (trust on first use). On every later connection the key must match, or the client stops before sending anything. Weak point: if an attacker is already there on the first connection, the user could trust the wrong key. The fix is to check the fingerprint with the admin first.

**12. An attacker copies the real server's public key. Can they pretend to be the server?**
No. In KEY_ACK the server must sign a hash of the whole handshake with its private key, and the copy has no private key. It also cannot open the session key, because that is encrypted with the real public key. Our attack test does exactly this with a fake server: the client refuses it and does not remember it.

**13. What happens if someone steals the server's key file?**
The file is encrypted with the server's password using scrypt. Each password guess takes about 0.2 seconds and 128 MiB of memory, so guessing is very slow. If they also get the password, they could pretend to be the server and decrypt recorded traffic, because there is no forward secrecy. Then the admin rotates the key at once. Forward secrecy (ECDHE) is in our future work.

**14. How do you rotate the server key without breaking users?**
`python -m scs rotate --name server` checks the password, makes a new key and moves the old one to an `archive` folder, so nothing is lost. Clients then see a big "KEY HAS CHANGED" warning. A user who knows about the rotation answers yes, and the new fingerprint is saved only after the server proves it owns the new key.

**15. Why RSA-2048, and not ECC or a bigger key?**
RSA is the public-key system of the course, and it does both jobs we need: encryption (OAEP) and signatures (PSS). 2048 bits gives about 112-bit security, which NIST accepts until 2030; 3072 bits would be slower for little gain in a student project, and `keygen --bits` already allows 3072 or 4096. ECC (X25519) would give smaller keys and forward secrecy, so it is our first idea for future work.

## Authentication (Karim)

**16. How are passwords stored, and why so slowly?**
Only as PBKDF2-HMAC-SHA256 with a random 16-byte salt and 600,000 iterations. The salt means equal passwords give different hashes and pre-computed tables are useless; the iterations make each guess expensive for someone who steals the database. After 5 failures the account is locked for 5 minutes.

**17. How does certificate login work?**
The server sends a random 32-byte challenge that can be used once and expires in 60 seconds. The client signs "SCS-LOGIN|username|challenge" with its private key, and the server checks the signature with the public key saved at registration. The private key never leaves the client.

## Networking (Adam)

**18. Walk me through the handshake.**
HELLO: the server sends its public key and a random nonce. The client checks the fingerprint against its known hosts. KEY_EXCHANGE: the client sends a random session key wrapped with RSA-OAEP and its own nonce. KEY_ACK: the server signs a SHA-256 hash of both messages with RSA-PSS. Both sides derive two AES keys with HKDF. Only then is the password sent, inside the encrypted channel.

**19. How do you stop replay and man-in-the-middle attacks?**
Replay: every message has a sequence number inside the authenticated data, and only exactly the next number is accepted. Man in the middle: the server signs the whole handshake, so swapping the key or a nonce breaks the signature, and a server key that changed from the pinned fingerprint stops the connection before anything is sent.

**20. Why two keys, one per direction?**
So a message the server sent cannot be bounced back to the server as if the client had sent it (reflection). The direction is also in the authenticated data, so even one shared key would fail.

**21. How does rekeying work?**
Like TLS 1.3 KeyUpdate: the sender sends REKEY as the last message under the old key, then both sides compute the next key with HKDF from the old one. It happens on `/rekey` and automatically every 1000 messages, and old keys cannot be computed from new ones.
