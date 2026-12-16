## Summary of the Chosen Techniques

@tab:choices summarises, for each module of the suite, the main options described in this chapter, the one we chose and the reason for the choice.

Table: The options for each module and the choice made {#tab:choices}

| Module | Options | Our choice | Why |
|---|---|---|---|
| Block cipher | DES, 3DES, AES; ECB, CBC, CTR, GCM, EAX | AES-256-GCM, a new random 12-byte nonce per message | Secrecy and integrity in one step; no padding; standard in TLS 1.3 |
| Hashing | MD5, SHA-1, SHA-256, HMAC-SHA256 | SHA-256 and HMAC-SHA256, compared in constant time | MD5 and SHA-1 have known collisions; SHA-256 has no practical attack |
| Public key | Textbook RSA, RSA with PKCS#1 v1.5, RSA-OAEP and PSS, ECC | RSA-2048 with OAEP and PSS, both with SHA-256 | Covered in the course; one module both encrypts the session key and signs |
| Key management | Plain key files, password-encrypted PKCS#8; certificate authority, trust on first use | PKCS#8 encrypted with scrypt and AES-256, HKDF channel keys, trust on first use, key rotation | No private key in plain text; works without a certificate authority, as SSH does |
| Authentication | Plain or salted hash, PBKDF2, scrypt, Argon2; passwords, challenge-response | PBKDF2-HMAC-SHA256 with 600,000 iterations and a 16-byte salt; RSA-PSS challenge-response | In the Python standard library and recommended by OWASP [20]; the private key never leaves the client |
| Networking | TLS 1.3, SSH, our own handshake | RSA key transport with a signed handshake and trust on first use | Reuses our RSA module; the cost is no forward secrecy |
