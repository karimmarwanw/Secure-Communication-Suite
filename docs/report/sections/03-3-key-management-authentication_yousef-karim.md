## Key Management and Authentication

### Key Management Module

The key management module, `scs/keymgmt/`, decides how every key in the suite is created, stored, sent and replaced. @tab:keys gives an overview.

Table: The keys of the suite and how they are protected {#tab:keys}

| Key | Created | Kept | Protected by |
|---|---|---|---|
| Server key pair (RSA) | `keygen`, or on the server's first start | `data/keys/server.pem` and `server.pub.pem` | Password-encrypted PKCS#8 (scrypt, AES-256-CBC) |
| User key pair (RSA, for certificate login) | `keygen --name <user>` on the user's computer | `data/keys/<user>.pem` | The same; the private key never leaves the client |
| Session key | 32 random bytes, new for every connection | Memory only | RSA-OAEP while it is sent |
| Channel keys | HKDF from the session key and both nonces | Memory only | Replaced on every rekey |
| Server fingerprints | On the first connection to a server | `data/known_hosts.json` on the client | Compared on every connection |

**Storage.** `KeyStore` saves each private key as an encrypted PKCS#8 file. The key that encrypts the file is derived from the owner's password with scrypt. Older pycryptodome versions use a scrypt cost eight times lower than the current OWASP recommendation, so the parameters are set explicitly to N = 2^17, r = 8 and p = 1 [16], [20]. Opening a key therefore takes about 0.2 seconds, which a user does not notice but which makes each password guess on a stolen file expensive. A wrong password, or a damaged file, raises `KeyStoreError`. Files are first written to a temporary file and then renamed, so a crash or a full disk never leaves a half-written key, and key names may contain only letters, digits, `-` and `_`, so a name cannot point outside the key folder.

**Distribution.** The session key is sent with hybrid encryption. The client creates 32 random bytes (`create_session_key`) and encrypts them with the server's public key (`wrap_session_key`, RSA-OAEP); the server decrypts them and refuses anything that is not exactly 32 bytes long (`unwrap_session_key`). Both sides then compute two AES-256 keys, one per direction, with HKDF-SHA256 [4] (`derive_channel_keys`). The client's and the server's random nonces are the HKDF salt, so every connection gets new channel keys, and a message recorded in one connection is useless in another.

**Authenticating the server's key.** A public key received over the network could come from a man in the middle, and the suite has no certificate authority. The client therefore uses trust on first use, as SSH does [7]. `KnownHosts` stores one fingerprint per server address and answers `new`, `match` or `mismatch`. On `mismatch` the handshake stops with a warning before the client has sent anything. On `new` the user is asked to confirm the fingerprint, and it is saved only after the server has signed the handshake, so a fake server that merely copied the real public key is never remembered. A damaged known-hosts file raises an error instead of being treated as empty; otherwise an attacker could erase every saved fingerprint by corrupting the file.

**Rotation.** `rotate_keypair` first opens the old key, which proves that the caller knows the password, then generates a new key and moves the old files to an `archive/` folder with the time of the rotation in their names. Clients then get the `mismatch` warning. The command-line client continues only if the user answers that they know the key was rotated, which they should check with the administrator, and the new fingerprint is saved only after the server proves that it owns the new key.

**Certificates.** `issue_certificate` creates a small certificate: a JSON object with the user's name, public key, start and end dates, and the fingerprint of the signing key, signed with RSA-PSS. The fields are sorted before signing, so the same certificate always gives the same bytes. `verify_certificate` checks the shape of the certificate, its issuer and its signature before it looks at the dates, so changing any field, including the expiry date, raises `IntegrityError`, and only an unchanged certificate that has expired raises `AuthenticationError`. The certificate login of the current version uses the public key saved at registration; signed certificates are ready for a version with a certificate authority.

Attack tests over real network connections confirm the design: a server whose key changed is refused before the client sends a single byte, a fake server holding a copy of the real public key fails the handshake and is not remembered, and neither the password nor the session token can be found in the recorded traffic, even after every base64 field is decoded. Each defence was also removed in a copy of the code to confirm that its test then fails.

> **To do (Karim):** A subsection `### Authentication Module` here: which authentication mechanisms are implemented and how the module verifies user identities (Phase 3, questions 2 and 3). About 1 page. Delete this box when your text is in.
