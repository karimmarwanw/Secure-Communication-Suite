# Conclusion and Future Work

## Conclusion

The aim of the project was to implement the main cryptographic techniques and to combine them correctly into one application that protects data both in transit and at rest. The Secure Communication Suite meets each of the objectives set at the start:

1. **Block cipher.** Every network message and every line of the chat history is encrypted with AES-256-GCM under a new random nonce, and the tests show that a change to any part of a ciphertext is refused. The skeleton's nonce reuse was found and removed.
2. **Public-key cryptosystem.** All keys are RSA-2048 or larger; session keys travel under RSA-OAEP and the server signs the handshake with RSA-PSS, both with SHA-256.
3. **Hashing.** Every chat message carries a SHA-256 digest checked by the server and the receiver, and all digests, tags and MACs are compared in constant time.
4. **Key management.** No private key is stored in plain text, every connection gets new channel keys, the server key can be rotated, and a changed server key is detected before the client sends anything.
5. **Authentication.** Passwords are stored only as salted PBKDF2-HMAC-SHA256 hashes with 600,000 iterations, users can instead log in by signing a single-use challenge, and an account is locked for 5 minutes after 5 failed logins.
6. **Internet services security.** Neither passwords, messages nor tokens can be read from the traffic, and changed, replayed, reordered and reflected messages are refused, as the attack tests show over real connections.
7. **Quality.** 579 automated tests cover 95% of the code, and they ran automatically on every change.

The remaining weaknesses (no forward secrecy, a server that can read the messages, and trust on first use) are consequences of choices made to keep the design simple, not errors, and they are described in the limitations.

## Lessons Learned

The main lesson of the project is that the cryptographic primitives were the easy part. AES-GCM, RSA and PBKDF2 are each a single library call; the work and the mistakes were in how they are combined. The skeleton code itself reused a nonce, pycryptodome quietly uses SHA-1 inside OAEP unless told otherwise, and a login that answers "unknown user" differently from "wrong password" leaks information even when the passwords are perfectly hashed. Each of these is invisible when the program is used normally, which is why the tests had to be written from the attacker's side: a test that only shows that the right password works says nothing about security, while a test that shows a replayed or changed message is refused does.

The second lesson concerns the details around the cryptography. Several of the problems we found or had to design against were not in any cryptographic function but in the code around it: a session that stayed valid after its token expired, an error that revealed which check had failed, a file that could be left half-written. Designing for failure, with one error message for every login failure, single-use challenges and atomic file writes, mattered as much as choosing strong algorithms.

Finally, agreeing on the interfaces of all modules before writing code let four people work in parallel without waiting for each other, and reviewed pull requests with automatic tests kept `main` working throughout the project.

## Future Work

- **Forward secrecy.** Replace RSA key transport with ephemeral elliptic-curve Diffie-Hellman (for example X25519), signed by the server's RSA key as in TLS 1.3, so that a stolen server key no longer reveals recorded sessions.
- **Stronger password hashing.** Move from PBKDF2 to Argon2id, which is memory-hard and recommended first by OWASP; the self-describing hash format lets old hashes be upgraded at the next login. Following NIST, the rule that a password must contain a letter and a digit could be replaced by a check against lists of breached passwords.
- **Multi-factor authentication.** Combine the password with a second factor, such as the existing key-based login or one-time codes.
- **End-to-end encryption.** Encrypt messages between the users themselves, as Signal does, so that the server forwards messages it cannot read.
- **Real certificates.** Use X.509 certificates issued by a certificate authority instead of trust on first use, with revocation.
- **A graphical interface** and support for more than one server.
