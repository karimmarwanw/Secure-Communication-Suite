## Objectives

The project has one objective for each module of the project description, and one for the quality of the whole suite. Each objective can be checked by an automated test.

1. **Block cipher.** Every message on the network and every entry of the stored chat history is encrypted with AES-256-GCM under a new random 12-byte nonce, and any change to the ciphertext, tag, nonce or associated data is rejected.
2. **Public-key cryptosystem.** All RSA keys have at least 2048 bits. Session keys are encrypted with RSA-OAEP and the server proves its identity with RSA-PSS signatures, both with SHA-256.
3. **Hashing.** Every chat message carries a SHA-256 digest that the server and the receiver check, and digests, tags and MACs are always compared in constant time.
4. **Key management.** No private key is ever stored in plain text: key files are encrypted with a password (scrypt and AES-256). Every connection gets new keys, the server's key can be rotated while the old one is archived, and a client detects a changed server key before it sends anything.
5. **Authentication.** Users log in with a password, which is stored only as a salted PBKDF2-HMAC-SHA256 hash with 600,000 iterations, or by signing a single-use challenge with their private key. An account is locked for 5 minutes after 5 failed logins.
6. **Internet services security.** No password, message or session token can be read from the network traffic, and changed, replayed, reordered or reflected messages are rejected.
7. **Quality.** Every module is covered by unit tests, the integrated suite by attack tests over real network connections, and all tests run automatically on every change.
