# Secure Communication Suite

An encrypted, authenticated, multi-client chat application written in Python, built as the
team project for **CSE461 Cryptography and Security** (Ain Shams University, CHEP, Fall 2026).

Users register, log in with a password or with their RSA private key, and chat through a
server. Every message after the handshake is encrypted and authenticated with AES-256-GCM
under a session key exchanged with RSA-OAEP. Passwords, private keys and the chat history are
protected at rest as well.

[![tests](https://github.com/karimmarwanw/Secure-Communication-Suite/actions/workflows/tests.yml/badge.svg)](https://github.com/karimmarwanw/Secure-Communication-Suite/actions/workflows/tests.yml)

## Contents

1. [Features](#features)
2. [Security design](#security-design)
3. [Repository layout](#repository-layout)
4. [Requirements](#requirements)
5. [Installation](#installation)
6. [Quick start](#quick-start)
7. [Command reference](#command-reference)
8. [Demo walkthrough](#demo-walkthrough)
9. [Runtime data](#runtime-data)
10. [Testing, coverage and linting](#testing-coverage-and-linting)
11. [Benchmark](#benchmark)
12. [Building the report](#building-the-report)
13. [Documentation](#documentation)
14. [Team](#team)
15. [Course](#course)

## Features

The suite implements the six modules the project specification asks for.

| Module | What it does | Code |
|---|---|---|
| Block cipher | AES-256-GCM (and EAX) with a fresh random 12-byte nonce on every call; file encryption; threaded encryption and decryption workers | `scs/crypto/symmetric.py`, `scs/crypto/worker.py` |
| Hashing | SHA-256 of bytes and files (streamed), HMAC-SHA256, constant-time verification | `scs/crypto/hashing.py` |
| Public key | RSA key generation (2048, 3072 or 4096 bits), RSA-OAEP (SHA-256) encryption, RSA-PSS (SHA-256) signatures, key fingerprints, hybrid RSA + AES-GCM encryption | `scs/crypto/asymmetric.py` |
| Key management | Password-protected key files (PKCS#8, scrypt + AES-256-CBC), key rotation with an archive, server fingerprint pinning (trust on first use), session-key exchange with HKDF, small signed certificates | `scs/keymgmt/` |
| Authentication | PBKDF2-HMAC-SHA256 password hashing (600,000 iterations, 16-byte salt), password policy, account lockout, session tokens, certificate login by RSA challenge and response | `scs/auth/` |
| Internet services security | Encrypted TCP chat between many clients: signed handshake, AES-GCM channel with sequence numbers, rekeying, private and broadcast messages, encrypted chat history | `scs/net/` |

On top of that, the command-line interface (`scs/__main__.py`) can show the cryptography at
work (`--verbose`) and demonstrate tamper detection (`--tamper`).

## Security design

A short summary. The full design, threat model and protocol are in
[docs/design.md](docs/design.md) and in the report.

**Handshake.** Three messages, before any user data is sent:

1. `HELLO`: the server sends its RSA public key and a random nonce.
2. `KEY_EXCHANGE`: the client checks the key's fingerprint against `known_hosts.json`
   (asking the user on a new or changed key), creates a random 32-byte session key and sends
   it wrapped with RSA-OAEP, plus its own nonce.
3. `KEY_ACK`: the server signs the SHA-256 of messages 1 and 2 with RSA-PSS. The client
   verifies the signature, so a man in the middle cannot swap the key or replay a handshake.

Both sides then derive one key per direction from the session key with HKDF-SHA256.

**Channel.** Every later message travels as `{type: "ENC", seq, nonce, ct, tag}`, encrypted
with AES-256-GCM. The associated data is `SCS1|C2S|<seq>` or `SCS1|S2C|<seq>`, and the
receiver accepts only the exact next sequence number, so a changed, replayed, reordered or
reflected message is rejected and the connection is closed. The keys change on `/rekey` and
automatically every 1,000 messages (HKDF of the old key).

**Messages.** Each chat message carries a SHA-256 digest of its text that the server checks,
and a session token that the server checks before routing it. The sender's name is taken from
the token, never from the message.

**Data at rest.**

| What | Where | Protection |
|---|---|---|
| Passwords | `data/users.json` | Salted PBKDF2-HMAC-SHA256, 600,000 iterations; never stored in plain text |
| Session tokens | server memory | 256-bit random tokens valid for one hour; only their SHA-256 is kept |
| Private keys | `data/keys/*.pem` | PKCS#8 encrypted with scrypt + AES-256-CBC under the owner's password |
| Chat history | `data/logs/*.log` | Each line AES-GCM encrypted under a key derived with PBKDF2 from the user's password |

**Limits against a malicious client.** Frames of at most 1 MiB, messages of at most 10,000
characters, a 10-second handshake limit, at most 100 connections, at most 100 messages
waiting per client, and an account lockout of 5 minutes after 5 failed logins.

**Not covered** (by design, see the threat model): the server can read messages (encryption is
hop by hop, as with TLS to a website), there is no forward secrecy, and a man in the middle
present on a client's very first connection would be trusted.

## Repository layout

```
.
├── scs/                        the application package
│   ├── __main__.py             command-line interface: python -m scs ...
│   ├── config.py               shared constants (key sizes, iterations, limits, port)
│   ├── errors.py               shared exceptions
│   ├── crypto/
│   │   ├── symmetric.py        AES-GCM / EAX, file encryption
│   │   ├── worker.py           threaded encryption and decryption workers
│   │   ├── hashing.py          SHA-256, HMAC-SHA256
│   │   └── asymmetric.py       RSA keys, OAEP, PSS, fingerprints, hybrid encryption
│   ├── keymgmt/
│   │   ├── keystore.py         encrypted key files, rotation, known hosts
│   │   ├── exchange.py         session key wrapping, HKDF channel keys
│   │   └── certificates.py     small signed certificates
│   ├── auth/
│   │   ├── passwords.py        PBKDF2 hashing and password policy
│   │   ├── userstore.py        JSON user database with lockout
│   │   ├── sessions.py         session tokens
│   │   ├── cert_auth.py        RSA challenge-response login
│   │   └── handlers.py         turns REGISTER / LOGIN messages into replies
│   └── net/
│       ├── framing.py          length-prefixed JSON frames over TCP
│       ├── secure_channel.py   AES-GCM channel with sequence numbers and rekeying
│       ├── protocol.py         message types and the handshake
│       ├── server.py           multi-client chat server
│       ├── client.py           chat client library
│       └── chatlog.py          encrypted chat history
├── tests/                      unit tests, one file per module
│   └── integration/            handshake, end-to-end chat, server and attack tests
├── scripts/
│   ├── benchmark.py            performance numbers for the report
│   ├── build_report.py         builds docs/report/Report.docx from Markdown
│   └── demo.sh                 opens the server and two clients for the live demo
├── docs/
│   ├── design.md               Phase 1 design: requirements, architecture, threat model
│   ├── demo/                   DEMO.md: the live demo script
│   ├── meetings.md             meeting minutes
│   ├── diagrams/               architecture, handshake, GCM and certificate-login figures
│   ├── test-results/           saved pytest, coverage and lint output for the report
│   ├── report/                 report sources (sections/) and the built Report.docx / .pdf
│   └── slides/                 Presentation.pptx and the Q&A sheet
├── .github/                    CI workflow, CODEOWNERS, pull request template
├── PLAN.md                     team plan: interfaces, tasks, timeline, git workflow
├── pyproject.toml              project metadata, pytest, black and ruff settings
└── requirements.txt            dependencies
```

`data/` is created at runtime and is never committed (see [Runtime data](#runtime-data)).

## Requirements

- **Python 3.11, 3.12 or 3.13.** CI runs on 3.11.
- **pycryptodome** 3.20 or newer (the only runtime dependency).
- For development: pytest, pytest-cov, black, ruff, and python-docx for the report builder.
  All of them are in `requirements.txt`.
- Windows, macOS or Linux.

## Installation

```bash
git clone https://github.com/karimmarwanw/Secure-Communication-Suite.git
cd Secure-Communication-Suite
python3.11 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Check that it works:

```bash
python -m scs --help
```

All commands below are run from the repository root with the virtual environment active.

## Quick start

Open three terminals.

```bash
# terminal 1: the server (creates its key pair on first run and asks for a password)
python -m scs server --verbose
```

```bash
# terminal 2: Alice
python -m scs client
/register alice
/login alice
```

```bash
# terminal 3: Bob
python -m scs client
/register bob
/login bob
/msg alice hi Alice
```

Passwords must be at least 8 characters long and contain a letter and a digit. Usernames are
3 to 32 letters, digits or underscores.

## Command reference

### `python -m scs keygen`

Creates a password-protected RSA key pair in `<data-dir>/keys/`.

```bash
python -m scs keygen --name <name> [--bits 2048|3072|4096] [--data-dir DIR]
```

| Option | Meaning | Default |
|---|---|---|
| `--name` | Name of the key pair (`server` for the server, your username for certificate login) | required |
| `--bits` | RSA key size | `2048` |
| `--data-dir` | Folder for keys, users and logs | `data` |

It writes `<name>.pem` (the encrypted private key) and `<name>.pub.pem`, and prints the
fingerprint. It refuses to overwrite an existing key: use `rotate` for that.

### `python -m scs rotate`

Replaces a key pair with a new one and moves the old one to `<data-dir>/keys/archive/`.

```bash
python -m scs rotate --name <name> [--bits 2048|3072|4096] [--data-dir DIR]
```

It asks for the current key's password and prints the old and new fingerprints. After the
server key is rotated, clients that pinned the old key see a fingerprint warning on reconnect.

### `python -m scs server`

Runs the chat server until Ctrl+C.

```bash
python -m scs server [--host HOST] [--port PORT] [--verbose] [--data-dir DIR]
```

| Option | Meaning | Default |
|---|---|---|
| `--host` | Address to listen on | `127.0.0.1` |
| `--port` | TCP port | `5050` |
| `--verbose` | Log connections and print every encrypted frame (sequence number, nonce, ciphertext, tag) | off |
| `--data-dir` | Folder for keys, users and logs | `data` |

On first run it creates the server key pair (`server.pem`) and asks for a password to protect
it; afterwards it asks for that password at every start. It prints the server fingerprint.

### `python -m scs client`

Connects to a server and opens the interactive chat shell.

```bash
python -m scs client [--host HOST] [--port PORT] [--verbose] [--tamper] [--data-dir DIR]
```

| Option | Meaning | Default |
|---|---|---|
| `--host` | Server address | `127.0.0.1` |
| `--port` | Server port | `5050` |
| `--verbose` | Show the cryptography at work: the encrypted frames, the server fingerprint check, the SHA-256 digests and the signing of the login challenge | off |
| `--tamper` | Flip one bit of the ciphertext of the next chat message, to show that the server rejects it and closes the connection | off |
| `--data-dir` | Folder for keys, known hosts and chat logs | `data` |

On the first connection to a server the client shows its fingerprint and asks
`Trust this server? [y/N]`. If the key of a known server changes, it prints a loud warning
and connects only if you confirm that the key was rotated.

`--data-dir` goes after the subcommand: `python -m scs client --data-dir data/alice`.

### Chat commands

Typed inside the client.

| Command | What it does |
|---|---|
| `/register <user>` | Create an account. Asks for a password twice. If a key pair named `<user>` exists in the data folder (made with `keygen --name <user>`), its public key is attached for `/certlogin`. |
| `/login <user>` | Log in with your password. |
| `/certlogin <user>` | Log in without sending a password: the server sends a random challenge and you sign it with your private key. Asks for the private key's password. |
| `<text>` | Send a message to everyone online. |
| `/msg <user> <text>` | Send a private message to one user. |
| `/users` | List the users who are online. |
| `/rekey` | Change the channel keys now (both directions). |
| `/history` | Show your chat history, decrypted from your encrypted log file. |
| `/help` | Show the list of commands. |
| `/quit` | Log out and leave (Ctrl+D or Ctrl+C also work). |

You must log in before sending messages, `/users`, `/rekey` or `/history`. To switch user,
restart the client.

## Demo walkthrough

For a live presentation, use the full script in [docs/demo/DEMO.md](docs/demo/DEMO.md): the
exact commands and inputs for each terminal, what to point out in the verbose output, and
which requirement each step proves. On macOS, `scripts/demo.sh` opens the server, two
clients and a tools shell side by side with a fresh data folder (`--tmux` for tmux instead
of Terminal.app).

The short version below shows every module. Run each step from the repository root.

1. **Key management.** Create the server key and look at it: the private key file is
   encrypted.

   ```bash
   python -m scs keygen --name server
   cat data/keys/server.pem          # -----BEGIN ENCRYPTED PRIVATE KEY-----
   ```

2. **Server.** Start it with `--verbose` to see every encrypted frame.

   ```bash
   python -m scs server --verbose
   ```

3. **Trust on first use.** Start a client. It shows the server fingerprint and asks to trust
   it; answer `y`. Quit and start it again: there is no question this time (with `--verbose`
   it says the fingerprint matches).

   ```bash
   python -m scs client --verbose
   ```

4. **Password authentication.** In two clients, `/register alice` and `/register bob`, then
   `/login alice` and `/login bob`. Open `data/users.json`: it holds only salted PBKDF2
   hashes.

5. **Lockout.** In a third client, `/login alice` five times with a wrong password: the
   account is locked for 5 minutes.

6. **Encrypted chat.** Alice sends `hello everyone` and `/msg bob hi Bob`; Bob types `/users`.
   The verbose output shows each frame's sequence number, nonce, ciphertext and tag, and the
   SHA-256 check. A packet capture on the loopback interface (Wireshark, or
   `sudo tcpdump -i lo0 -A port 5050` on macOS) shows only ciphertext.

7. **Tamper detection.** Start a client with `--tamper`, log in and send a message. One bit of
   its ciphertext is flipped; the server rejects it and closes that connection, and the other
   clients carry on.

   ```bash
   python -m scs client --tamper
   ```

8. **Certificate login.** Create a key pair for a new user, register (the public key is
   attached), then log in by signing a challenge.

   ```bash
   python -m scs keygen --name carol
   python -m scs client
   /register carol
   /certlogin carol
   ```

9. **Rekeying and key rotation.** Type `/rekey` in a client. Then stop the server, rotate its
   key and start it again: the clients warn that the key changed, which here is explained by
   the rotation.

   ```bash
   python -m scs rotate --name server
   python -m scs server --verbose
   ```

10. **Encrypted history.** Type `/history` in a client to see the decrypted messages, then
    look at the raw log file: it is ciphertext.

    ```bash
    cat data/logs/alice.log
    ```

## Runtime data

Everything the programs store goes into the data folder (`data/` by default, or `--data-dir`).
It is listed in `.gitignore` and must never be committed.

```
data/
├── keys/
│   ├── server.pem, server.pub.pem   server key pair (private key encrypted)
│   ├── <user>.pem, <user>.pub.pem   user key pairs for certificate login
│   └── archive/                     old keys kept by rotate
├── users.json                       user accounts (PBKDF2 hashes, public keys, lockout state)
├── known_hosts.json                 pinned server fingerprints (client side)
└── logs/
    ├── <user>.log                   encrypted history after /login
    └── <user>.cert.log              encrypted history after /certlogin
```

The two log files exist because each one is keyed with a different password (the account
password, or the private key's password). To start from scratch, delete the data folder.

## Testing, coverage and linting

```bash
pytest                                       # the whole suite
pytest -v tests/test_symmetric.py            # one file
pytest -m "not slow"                         # skip the slow RSA-3072 test
pytest --cov=scs --cov-report=term-missing   # with coverage
ruff check .                                 # lint
black --check .                              # formatting (black . to fix)
```

The suite has unit tests for every module and integration tests that run a real server:
the handshake, end-to-end chat, server limits, and attacks in
`tests/integration/test_attacks.py`: a swapped or changed server key (man in the middle), a
password visible in the traffic, chat before login, password guessing and lockout, an expired
token, and tampered, replayed and reordered frames, and a tampered chat log.

GitHub Actions runs `ruff check .`, `black --check .` and
`pytest --cov=scs --cov-report=term-missing` on Python 3.11 for every push and pull request
([.github/workflows/tests.yml](.github/workflows/tests.yml)). The saved output used in the
report is in [docs/test-results/](docs/test-results/).

## Benchmark

Measures AES-GCM throughput (1 KB, 1 MB, 10 MB), RSA-2048 and RSA-3072 key generation,
signing, verification, OAEP encryption and decryption, and PBKDF2 at 100,000, 300,000 and
600,000 iterations. Each figure is the average of 10 runs.

```bash
python -m scripts.benchmark
```

or, equivalently, `PYTHONPATH=. python scripts/benchmark.py` (macOS and Linux). Running
`python scripts/benchmark.py` alone fails with `No module named 'scs'`, because Python then
looks for packages in `scripts/` rather than the repository root.

## Building the report

The report is written in Markdown in [docs/report/sections/](docs/report/sections/) and built
into `docs/report/Report.docx`. See [docs/report/README.md](docs/report/README.md) for the
writing rules.

```bash
python scripts/build_report.py             # writes docs/report/Report.docx
python scripts/build_report.py diagrams    # renders docs/diagrams/*.svg to PNG (needs Chrome)
```

To make the PDF, open `Report.docx` in Word, answer **Yes** to update the fields (this fills
the table of contents), then save it as `Report.pdf`.

## Documentation

| File | Contents |
|---|---|
| [docs/design.md](docs/design.md) | Requirements, architecture, threat model, module design, protocol, design decisions |
| [docs/demo/DEMO.md](docs/demo/DEMO.md) | Step-by-step live demo script, with the launcher `scripts/demo.sh` |
| [PLAN.md](PLAN.md) | Shared interfaces, tasks and acceptance criteria, timeline, git workflow, testing strategy |
| [docs/report/](docs/report/) | The final report (`Report.docx`, `Report.pdf`) and its Markdown sources |
| [docs/slides/](docs/slides/) | The presentation and the Q&A sheet |
| [docs/diagrams/](docs/diagrams/) | Figures (SVG sources and PNG renders) |

## Team

| Member | Student ID | Responsibilities |
|---|---|---|
| Adam Heshmat | 23P0222 | Networking and integration: framing, secure channel and rekeying, handshake, server, client, integration tests; repository set-up; the report |
| Karim Marwan | 23P0009 | Authentication: password hashing, user store, session tokens, certificate login; the command-line interface; this README |
| Yousef Waleed | 23P0254 | Public-key cryptography and key management: RSA, key storage and rotation, known hosts, key exchange, certificates; the system design |
| Mohammed Sameh | 23P0161 | Block cipher and hashing: AES-GCM, threaded workers, SHA-256 and HMAC, hybrid encryption, encrypted chat log, benchmark; the slides |

Reviewers per folder are listed in [.github/CODEOWNERS](.github/CODEOWNERS).

## Course

- **Course:** CSE461 Cryptography and Security
- **University:** Ain Shams University, Faculty of Engineering (CHEP), Fall 2026
- **Project:** Secure Communication Suite: A Cryptography Application in Python
- **Submission deadline:** Friday, December 18, 2026
