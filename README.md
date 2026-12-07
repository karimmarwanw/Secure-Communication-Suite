# Secure Communication Suite

CSE461 course project: an encrypted, authenticated multi-client chat application in Python
(AES-GCM, RSA-OAEP/PSS, SHA-256/HMAC, key management, PBKDF2 authentication, secure TCP channel).

> Status: skeleton. Module bodies are stubs that raise `NotImplementedError`.
> See [PLAN.md](PLAN.md) for the full design, interfaces (section 4) and tasks (section 5).

## Install

```bash
python3.11 -m venv .venv
source .venv/bin/activate        # Windows: .venv\\Scripts\\activate
pip install -r requirements.txt
```

## Run

```bash
python -m scs keygen --name server
python -m scs server --host 127.0.0.1 --port 5050 [--verbose]
python -m scs client --host 127.0.0.1 --port 5050 [--verbose] [--tamper]
# inside the client: /register /login /certlogin /msg <user> <text> /users /rekey /history /quit
```

## Test

```bash
pytest -v
pytest --cov=scs --cov-report=term-missing
ruff check . && black --check .
```

## Layout

| Folder | Contents | Owner |
|---|---|---|
| `scs/crypto/` | AES, threaded worker, hashing, RSA | Mohammed, Youssef |
| `scs/keymgmt/` | key store, key exchange, certificates | Youssef |
| `scs/auth/` | passwords, user store, sessions, certificate login | Karim |
| `scs/net/` | framing, secure channel, protocol, server, client, chat log | Adam (chat log: Mohammed) |
| `tests/` | unit, integration and attack tests | everyone |
| `docs/` | design doc, meetings, report, slides | everyone |

`data/` is created at runtime (keys, users, logs) and is never committed.
