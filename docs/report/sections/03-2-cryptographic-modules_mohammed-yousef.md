## Cryptographic Modules

### Block Cipher Module

The block cipher module, `scs/crypto/symmetric.py`, encrypts every chat message on the network and every line of the stored chat history. It uses AES-256 in GCM mode, shown in @fig:gcm. `generate_key` returns 32 random bytes from pycryptodome's secure generator. `encrypt(key, plaintext, aad)` creates a new AES-GCM cipher with a new random 12-byte nonce, adds the associated data, and returns an `EncryptedBlob` that holds the nonce, the ciphertext and the 16-byte tag. The nonce is not secret, so it travels with the ciphertext; `to_dict` and `from_dict` turn a blob into base64 text for JSON messages and files. `decrypt(key, blob, aad)` rebuilds the cipher from the nonce and checks the tag before it returns anything. If the key is wrong, or one bit of the ciphertext, the tag, the nonce or the associated data was changed, it raises `IntegrityError` and returns no plaintext. EAX mode is supported through the same functions, and `encrypt_file` and `decrypt_file` protect whole files; a file is decrypted only after its tag has been checked, so a changed file never produces a partial plaintext.

![AES-256-GCM encryption in the block cipher module](../../diagrams/gcm.png){#fig:gcm}

The secure channel puts the message's sequence number and direction in the associated data, so they are protected without being encrypted. The encrypted chat log derives its key from the user's password with PBKDF2 and a random salt, and stores each message as one encrypted line. `hybrid_encrypt` uses the module for data longer than one RSA block: AES-GCM encrypts the data and RSA-OAEP encrypts only the AES key.

**The skeleton's nonce reuse.** The project description gives a skeleton `EncryptionWorker`, a thread that takes messages from one queue and puts encrypted messages on another. It creates one AES cipher object in its constructor and uses it for every message. This has three problems. pycryptodome refuses a second encryption with the same cipher object, so the second message raises an error. Even if it were allowed, every message would be encrypted with the same key and nonce, which reveals the XOR of the plaintexts and allows forged tags, as explained in the literature review. And the worker never outputs the nonce, so nobody could decrypt its messages. Our worker calls `encrypt` for every message, so each one gets a new cipher and a new nonce, and it outputs the whole blob:

```
def run(self) -> None:
    """Encrypt items until the None stop signal is read."""
    while True:
        item = self.plaintext_queue.get()
        if item is None:
            break
        self.ciphertext_queue.put(encrypt(self.key, item, self.aad))
```

It also uses a 32-byte key instead of the skeleton's 16 bytes. A matching `DecryptionWorker` decrypts the blobs in the same order; when a blob fails its tag check, it puts the `IntegrityError` on the output queue instead of stopping, so the program can see which message was changed. The tests check that messages come out in order and complete, that `None` stops the thread, that every tampered field is rejected, and that 100 encryptions of the same message under one key give 100 different nonces and ciphertexts.

### Public-Key Module

The public-key module, `scs/crypto/asymmetric.py`, is what lets two computers that share no secret start a secure conversation, and what lets each of them check who is on the other side. In the suite it has three roles.

**Delivering keys.** At the start of every connection the client creates a random 32-byte AES key and encrypts it with the server's public key using RSA-OAEP (`rsa_encrypt`). Only the server's private key can decrypt it (`rsa_decrypt`), so an eavesdropper who records the handshake learns nothing about the key. Mohammed's `hybrid_encrypt` uses the same function to protect data longer than one RSA block: AES-GCM encrypts the data and RSA-OAEP encrypts only the AES key.

**Proving identity.** `sign` and `verify_signature` implement RSA-PSS. The server signs a SHA-256 hash of the handshake to prove that it owns its private key, and a user signs a login challenge to prove that they own theirs. A fake server can copy the real server's public key, but it cannot produce this signature.

**Naming keys.** A public key is too long for a person to compare, so `fingerprint` reduces it to the first 16 bytes of the SHA-256 hash of its DER encoding, written as colon-separated hexadecimal. The client stores and compares these fingerprints, and the command-line interface shows them to the user. `public_key_to_pem` and `public_key_from_pem` convert keys to text for files and messages; when reading a key, the module refuses broken input, a private key where a public one is expected, and any key shorter than 2048 bits, so a weak key cannot be smuggled in.

Two details matter for security. pycryptodome uses SHA-1 inside OAEP unless told otherwise, so SHA-256 is always passed explicitly. And when decryption fails, the error is the same whatever the cause, so it cannot serve as the padding oracle of Bleichenbacher's attack [11] (shortened from `scs/crypto/asymmetric.py`):

```
def rsa_encrypt(public_key, data):
    # hashAlgo must be explicit: pycryptodome defaults to SHA-1.
    return PKCS1_OAEP.new(public_key, hashAlgo=SHA256).encrypt(data)

def rsa_decrypt(private_key, ciphertext):
    try:
        return PKCS1_OAEP.new(private_key, hashAlgo=SHA256).decrypt(ciphertext)
    except ValueError as exc:
        # One message for every cause, so an attacker learns nothing from the error.
        raise IntegrityError("RSA decryption failed: wrong key or corrupted data") from exc
```

`verify_signature` returns `False` for any change to the data, the signature or the key, instead of raising an error, so every caller has to handle a failed check. Key generation refuses sizes below 2048 bits. Besides the unit tests, the fingerprint was checked against a key whose fingerprint was computed independently with OpenSSL, and 6000 deliberately broken key texts were fed to `public_key_from_pem` without a single crash.

### Hashing Module

The hashing module, `scs/crypto/hashing.py`, uses Python's `hashlib` and `hmac`. `sha256` and `sha256_hex` return the digest of some data, and `sha256_file` hashes a file in 64 KiB pieces, so a large file never has to fit in memory. `hmac_sha256` computes an HMAC-SHA256 tag under a key. The two checking functions, `verify_sha256` and `verify_hmac`, compute the expected value again and compare it with `hmac.compare_digest`, which takes the same time whether the first byte or the last byte differs. They return `False`, instead of raising an error, when the digest is wrong, is not valid hexadecimal or has the wrong type, so a malformed message cannot crash the server.

Hashing ensures integrity in three places. First, every chat message carries the SHA-256 digest of its text. The server checks it before forwarding the message and the receiver checks it again, so a message whose text was changed is refused. The server forwards a digest that it computed itself, not the sender's copy, so a malformed digest cannot reach the receiver. Second, SHA-256 is part of the handshake: the server signs a SHA-256 hash of the handshake messages, and a public key is named by the first 16 bytes of its SHA-256 fingerprint. Third, HMAC-SHA256 is the basis of HKDF, which derives the channel keys. A digest on its own does not stop an attacker who can also replace the digest, so on the network every frame is additionally protected by the GCM tag, which depends on the key; the digest is a second check that also covers the time the message spends on the server. The module was tested with the SHA-256 test vectors from NIST and the HMAC-SHA256 vectors from RFC 4231, and a file hashed in pieces gives the same digest as the same bytes hashed at once.
