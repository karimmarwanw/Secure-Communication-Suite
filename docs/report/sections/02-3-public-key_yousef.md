## Public-Key Cryptography

Public-key cryptography uses a pair of keys: a public key that anyone may know and a private key that only its owner keeps [2], [19]. It solves two problems that symmetric ciphers cannot: sending a secret to someone with whom no key is shared yet, and *digital signatures*, which prove who produced a message. Public-key operations are much slower than symmetric ones, so in practice they only encrypt a short symmetric key or sign a short hash, never bulk data.

**RSA** rests on the difficulty of factoring the product of two large primes. Used directly ("textbook RSA"), it is deterministic, so the same message always gives the same ciphertext, and it is malleable: an attacker can turn the encryption of a message into the encryption of a related message without knowing either. Real systems therefore always add padding. The older PKCS#1 v1.5 encryption padding is still common, but Bleichenbacher showed that a server which reveals whether a ciphertext was correctly padded lets an attacker decrypt messages by sending many chosen ciphertexts [11]. **OAEP** (Optimal Asymmetric Encryption Padding) [12] mixes the message with a random seed through a mask generation function before the RSA operation. It is randomised, so the same key encrypted twice gives two different ciphertexts, and it resists chosen-ciphertext attacks. The current RSA standard, PKCS#1 v2.2 [10], requires OAEP for new applications.

For signatures, the same standard defines **PSS** (Probabilistic Signature Scheme) [13]. PSS adds a random salt to the hash before signing and has a security proof that links forging a signature to breaking RSA itself; the older v1.5 signature padding has no such proof. OAEP and PSS both take a hash function as a parameter. SHA-256 should be chosen explicitly, because some libraries, including pycryptodome, use SHA-1 when none is given.

**Elliptic-curve cryptography (ECC)** rests on the discrete logarithm problem on an elliptic curve. It reaches the same security as RSA with much smaller keys, and key generation and signing are much faster. Modern protocols therefore prefer it: TLS 1.3 agrees on keys with ephemeral elliptic-curve Diffie-Hellman such as X25519 [3], [15]. ECC is normally used to agree on a shared secret, not to encrypt data directly.

Key sizes are chosen by the security level they give, measured in bits: an attack must do about 2^n operations to break an n-bit level. @tab:keysizes shows NIST's comparison [14]. A 2048-bit RSA key gives about 112 bits of security, which NIST accepts until 2030; 3072 bits gives 128 bits, the level of AES-128.

Table: Key sizes of comparable security, from NIST SP 800-57 {#tab:keysizes}

| Security level (bits) | Symmetric cipher | RSA modulus (bits) | ECC key (bits) |
|---|---|---|---|
| 112 | 3DES | 2048 | 224–255 |
| 128 | AES-128 | 3072 | 256–383 |
| 192 | AES-192 | 7680 | 384–511 |
| 256 | AES-256 | 15360 | 512 and more |

The project description allows RSA or ECC. We chose RSA because it is the public-key system covered in the course [2], pycryptodome supports OAEP and PSS directly, and one module can both encrypt the session key and sign the handshake. The price is larger keys, slower key generation and, as the section on secure communication protocols explains, no forward secrecy when RSA is used to transport the session key.
