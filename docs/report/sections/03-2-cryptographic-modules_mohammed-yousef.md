## Cryptographic Modules

> **To do (Mohammed):** A subsection `### Block Cipher Module` here: how the block cipher module works and the fix of the skeleton's nonce reuse (Phase 2, question 1). Then a subsection `### Hashing Module` after the public-key module below: how hashing ensures integrity (question 3). About 1.3 pages for both. Delete this box when your text is in.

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
