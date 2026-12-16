## Limitations

The suite has several limitations, most of them chosen to keep the project at the size of a course project.

- **No forward secrecy.** The session key is sent encrypted with the server's RSA key. Anyone who records the traffic and later steals the server's private key and its password can decrypt every recorded session. Ephemeral Diffie-Hellman, as in TLS 1.3, would avoid this.
- **Simple certificates.** User certificates are small JSON objects signed with RSA-PSS, not X.509 certificates, and there is no certificate authority and no revocation list.
- **The server can read messages.** Each connection is encrypted between a client and the server, not between the two users. The server decrypts every message and encrypts it again for the receiver, so whoever controls the server can read and change the chat.
- **The first connection is trusted.** Trust on first use cannot detect a man in the middle who is already present on a client's very first connection to a server, unless the user compares the fingerprint with the administrator.
- **One server, command line only.** The suite runs a single server process that keeps its users in one file, and it has no graphical interface.
