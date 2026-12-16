# Introduction

## Problem and Motivation

Internet services move data across networks that their users do not control. On the way, a passive attacker can read the traffic, and an active attacker can change it, replay old messages, delete messages or pretend to be the server. Data that stays on a computer is exposed too: a stolen password file, private key or chat history can reveal as much as an intercepted message.

Cryptography provides the building blocks against these threats: block ciphers for secrecy, hash functions and signatures for integrity, public-key systems for distributing keys, and slow password hashing for storing credentials. Each block is secure only under conditions that are easy to break when they are combined. A cipher used without authentication can be changed undetected, a nonce used twice can reveal plaintext, a key exchanged without authenticating the other side can be intercepted, and a password sent before the channel is encrypted can be read. The goal of this project is therefore not only to implement each technique but to integrate them correctly into one working application and to show, with tests, that the combination resists the attacks it is designed against.

## Project Scope

The Secure Communication Suite is a command-line chat application. A server accepts many clients over TCP; users register, log in with a password or with their RSA key, and send messages to one user or to everyone online. The suite covers the six modules of the specification and protects both data in transit and data at rest.

The project is written in Python 3.11 with pycryptodome for the cryptographic primitives, pytest for testing and GitHub Actions for continuous integration. To keep the scope realistic for the course, the following are out of scope: a graphical interface, end-to-end encryption between users (the server can read messages, as with a website protected by TLS), X.509 certificates issued by a real certificate authority, and deployment on a public network.

## User Stories

The specification describes the suite through six user stories. The table below shows how each one is met and which module carries it.

Table: The six user stories and how the suite meets them

| User story ("As a user, I want to ...") | How the suite meets it | Module (owner) |
|---|---|---|
| encrypt my messages using a block cipher so that they can be securely transmitted | Every message after the handshake is encrypted with AES-256-GCM, with a fresh nonce per message | Block cipher (Mohammed), secure channel (Adam) |
| use public key cryptosystems to securely share keys with my communication partner | The session key travels encrypted with the server's RSA key (OAEP); the server signs the handshake (PSS) | Public key (Yousef), handshake (Adam) |
| verify the integrity of my received messages using hashing functions | Each chat message carries its SHA-256 digest, checked by the server and the receiver; the GCM tag protects every frame | Hashing (Mohammed) |
| manage my cryptographic keys securely | Private keys are stored encrypted with a password; keys can be generated, rotated and pinned | Key management (Yousef) |
| authenticate myself to the system to ensure secure access | Password login (salted PBKDF2, lockout) or certificate login (RSA challenge-response), then a session token | Authentication (Karim) |
| secure my internet services using the provided cryptographic modules | The chat itself: handshake, encrypted channel, authenticated server, limits against abuse | Internet services (Adam, with Karim's CLI) |

## Team and Process

The team has four members, and each owns modules end to end: Mohammed Sameh the block cipher, hashing and the encrypted chat log; Yousef Waleed public-key cryptography and key management; Karim Marwan authentication and the command-line interface; Adam Heshmat networking, integration and this report. The shared interfaces between modules were agreed in a written plan before coding started, so each member could build and test their module independently.

All work went through Git: every change was made on a branch and merged through a pull request, and GitHub Actions ran the linters (ruff, black) and the full test suite on every push. Code reviews and testing on different operating systems found real defects that were fixed before submission; section 5.4 describes them. Appendix C lists each member's contribution.

## Report Organisation

Section 3 states the research objectives. Section 4 surveys the literature behind each module and the protocols our design follows. Section 5 describes the methodology phase by phase and answers each phase's questions under its own heading. Section 6 presents the test results, the security evaluation and the performance measurements, and section 7 concludes. The appendices contain the user manual, the full test output, the team contributions and the meeting minutes.
