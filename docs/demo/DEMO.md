# Live demo script

A step-by-step script for showing the Secure Communication Suite live, for example in the
TA discussion. It takes about 15 minutes and touches every module and every functional
requirement (FR1 to FR10 in [docs/design.md](../design.md)).

Every step says **where** to type (which terminal), **what** to type, **what appears**, and
**what to point out**. Every command below was run end to end on macOS before this script
was written.

## Contents

1. [Before the discussion](#before-the-discussion)
2. [Open the four terminals](#open-the-four-terminals)
3. [The demo, step by step](#the-demo-step-by-step)
4. [The attack tests](#the-attack-tests)
5. [Reset](#reset)
6. [If something goes wrong](#if-something-goes-wrong)
7. [Requirement map](#requirement-map)

## Before the discussion

Do this once, the day before.

```bash
cd Secure-Communication-Suite
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest -q            # everything should pass
```

Use these passwords during the demo, so you never have to think about them. They all meet
the password policy (at least 8 characters, a letter and a digit).

| Used for | Password |
|---|---|
| Server private key (`server.pem`) | `ServerPass1` |
| Account `alice` | `AlicePass1` |
| Account `bob` | `BobPass123` |
| Account `carol` (password login) | `CarolPass1` |
| Carol's private key (`carol.pem`, certificate login) | `CarolKey1` |
| Wrong password for the lockout step | `WrongPass9` |

Passwords are typed with `getpass`, so nothing appears on screen while you type them. That
is expected; say so, because it looks like the terminal froze.

Make the terminal font large (Cmd + a few times in Terminal.app) so the TA can read the
verbose lines.

## Open the four terminals

### With the launcher (recommended)

```bash
scripts/demo.sh
```

It deletes `data/demo` (the demo's own data folder, never your normal `data/`), then opens
four Terminal.app windows in a 2 x 2 grid. Each one is already in the repository root with
the virtual environment active, and all four use `--data-dir data/demo`.

| Window | Position | What runs in it |
|---|---|---|
| **SCS server** | top left | `python -m scs server --verbose` |
| **SCS tools** | bottom left | a shell for `keygen`, `cat`, extra clients and the tests |
| **SCS alice (verbose)** | top right | `python -m scs client --verbose`, started as soon as the server listens |
| **SCS bob** | bottom right | `python -m scs client` (no `--verbose`, to compare) |

In the tools window, `$SCS_DATA` is `data/demo` and `$SCS_PORT` is `5050`, so the commands
below can be pasted as they are. When a program in a window ends, the window stays open
and prints the exact command to start it again.

Options: `--keep` (do not delete `data/demo`), `--port 5051` (if 5050 is busy),
`--tmux` (one tmux window with four panes instead of Terminal.app), `--dry-run` (print
what it would open). The first time, macOS may ask whether your terminal may control
Terminal.app: allow it.

### Without the launcher

Open four terminals in the repository root, run `source .venv/bin/activate` in each, then
in the fourth one:

```bash
export SCS_DATA=data/demo SCS_PORT=5050
rm -rf data/demo
```

and start the programs yourself, in this order (wait for the server before the clients):

```bash
python -m scs server --verbose --data-dir data/demo                    # terminal 1, server
python -m scs client --verbose --data-dir data/demo                    # terminal 2, alice
python -m scs client --data-dir data/demo                              # terminal 3, bob
```

## The demo, step by step

### Step 1. Server key: generated and stored encrypted (FR8, key management)

**Server window.** The data folder is empty, so the server creates its RSA-2048 key pair:

```
No server key yet, creating one (or run: python -m scs keygen --name server).
Password to protect the new server key:      ServerPass1
Repeat it:                                   ServerPass1
Listening on 127.0.0.1:5050
Server fingerprint: 1A:3B:19:...
Press Ctrl+C to stop.
```

**Tools window.**

```bash
ls $SCS_DATA/keys
head -3 $SCS_DATA/keys/server.pem
```

**Point out:** the private key file starts with `-----BEGIN ENCRYPTED PRIVATE KEY-----`:
PKCS#8, encrypted with scrypt + AES-256-CBC under the password. Stealing the file is not
enough to use the key (NFR1, "stolen disk" row of the threat model). `server.pub.pem` is
the public half, in clear on purpose. Keep the fingerprint on screen for step 2.

### Step 2. Handshake and trust on first use (FR9, internet services)

**Alice window.** As soon as the server listens, Alice's client connects:

```
New server 127.0.0.1:5050, fingerprint 1A:3B:19:...
Trust this server? [y/N]     y
   [handshake done: RSA-OAEP session key, HKDF channel keys, AES-256-GCM]
Connected. Type /help for the commands.
```

**Bob window.** Bob uses the same data folder, so the key is already pinned in
`known_hosts.json`: no question, it connects straight away. (If you started Bob first, you
get the question there instead; answer `y`.)

**Point out:**
- The fingerprint Alice is asked about is the one the server printed: compare them aloud.
- The three handshake messages: `HELLO` (server key + nonce), `KEY_EXCHANGE` (a random
  32-byte session key wrapped with RSA-OAEP), `KEY_ACK` (the server signs the hash of both
  messages with RSA-PSS, which proves it owns the private key). HKDF then gives one AES key
  per direction.
- `cat $SCS_DATA/known_hosts.json` in the tools window shows the pinned fingerprint.

### Step 3. Nothing works before login (FR2, authentication)

**Bob window.**

```
hello?
Log in first: /login <user> or /certlogin <user>
```

**Point out:** here the client stops it before sending. The server checks too: every chat or
`/users` request needs a valid session token, which attack test 4 (`test_chat_before_login_rejected`)
proves by sending such requests straight to the server, with no token, an empty one or a
made-up one; all get `AUTH_FAIL` and reach nobody.

### Step 4. Register and log in with a password (FR1, FR2, authentication)

**Alice window.**

```
/register alice
New password for alice:      AlicePass1
Repeat it:                   AlicePass1
   [-> ENC seq=1 nonce=LyjGOMnt8o9e5QQY ct=PM0n0F3rXXO8GfUY5QK4CqnM... (62 B) tag=4F7LjX...]
   [<- ENC seq=1 nonce=8xGlrROtxY3vdlmQ ct=4J++ed8Qe6jFMP4IrkSXv+Wo... (37 B) tag=Q474Nh...]
Registered alice. The server stores only a salted PBKDF2 hash.
Now log in with /login alice
/login alice
Password for alice:          AlicePass1
Logged in as alice.
```

**Bob window:** the same with `/register bob`, `/login bob` and `BobPass123`.

**Server window:** `INFO registered alice`, `INFO alice logged in`, and the same encrypted
frames as Alice's window, seen from the other side (`<-` received, `->` sent, with the
client's address and port).

**Tools window.**

```bash
python -m json.tool $SCS_DATA/users.json
```

**Point out:**
- The password itself travels only inside an `ENC` frame: the eavesdropper sees ciphertext
  (attack test 9, `test_password_not_in_traffic`, records the whole connection and searches
  it for the password).
- `users.json` holds `pbkdf2_sha256$600000$<salt>$<hash>`: 600,000 iterations, a random
  16-byte salt per user, never the password (NFR1). Alice and Bob get different salts.
- The server's answer to `/login` contains a session token. The server keeps only its
  SHA-256, and it expires after one hour.

### Step 5. Encrypted broadcast and private messages (FR3, internet services, hashing)

**Alice window.**

```
hello everyone
   [SHA-256(text) = e09f970f737cfb00044a7ce0...]
   [-> ENC seq=3 nonce=0QKSLcRhMPB5q762 ct=+c6Qoo0HkYKYnRLdEDtW3YtT... (179 B) tag=EcsjMN...]
```

**Bob window:** `[alice -> everyone] hello everyone`

**Bob window.**

```
/msg alice hi Alice, this one is only for you
```

**Alice window:**

```
   [<- ENC seq=3 nonce=OdFXDwMtEKCYdTt7 ct=gVLGzBOpkloTVhbHMeKGEFvB... (189 B) tag=sVEf+M...]
   [SHA-256 96a358c9f799b1a12d0499c6... OK]
[bob -> alice] hi Alice, this one is only for you
```

**Point out (in the verbose lines):**
- `seq` goes up by exactly one per frame in each direction. The receiver accepts only
  `last + 1`, and the sequence number and direction (`SCS1|C2S|3`) are in the GCM
  associated data, so a replayed, reordered or reflected frame fails.
- The `nonce` is different in every frame (12 random bytes): the same text sent twice gives
  a different ciphertext.
- `tag` is the 16-byte GCM tag that authenticates the frame.
- In the server window, one message from Alice (`<-` on her port) becomes one new frame per
  receiver (`->` on Bob's port) with a different nonce and ciphertext: each connection has
  its own keys. The server decrypts and re-encrypts (hop by hop, as with TLS; stated in the
  threat model).
- The SHA-256 of the text is computed by the sender, checked by the server, and checked again
  by the receiver (`OK`).
- The sender's name comes from the session token, never from the message, so Bob cannot
  send as Alice.

### Step 6. Who is online (FR4)

**Bob window.**

```
/users
Online: alice, bob
```

### Step 7. Rekeying (FR6, key management)

**Alice window.**

```
/rekey
Channel keys changed (HKDF of the old keys, both directions).
after the rekey
```

**Bob window:** `[alice -> everyone] after the rekey`

**Point out:** both sides derive the new keys from the old ones with HKDF-SHA256, so no key
travels over the network. The sequence numbers keep counting (the next frame is `seq=5`),
only the keys change. The same happens automatically every 1,000 messages.

### Step 8. Encrypted chat history (FR7, block cipher, hashing)

**Alice window.**

```
/history
  [alice -> everyone] hello everyone
  [bob -> alice] hi Alice, this one is only for you
  [alice -> everyone] after the rekey
(decrypted from data/demo/logs/alice.log; the file itself is ciphertext)
```

**Tools window.**

```bash
cat $SCS_DATA/logs/alice.log
```

**Point out:** each line of the file is
`{"mode": "GCM", "nonce": ..., "ciphertext": ..., "tag": ...}`, encrypted with AES-256-GCM
under a key derived with PBKDF2 from Alice's password. Changing one bit of the file is
detected when it is read (attack test 10, `test_chatlog_tamper_detected`).

### Step 9. Certificate login: no password sent (FR1, FR2, FR8, public key)

**Tools window.** Make a key pair for Carol, then start a third client as Carol:

```bash
python -m scs keygen --name carol --data-dir $SCS_DATA
```

```
Password to protect the private key 'carol':   CarolKey1
Repeat it:                                     CarolKey1
Generating an RSA-2048 key pair...
Private key: data/demo/keys/carol.pem  (PKCS#8, scrypt + AES-256-CBC)
Public key:  data/demo/keys/carol.pub.pem
Fingerprint: 9A:41:0A:...
```

```bash
python -m scs client --verbose --port $SCS_PORT --data-dir $SCS_DATA
```

```
/register carol
New password for carol:      CarolPass1
Repeat it:                   CarolPass1
Attaching your public key 9A:41:0A:... for /certlogin.
Registered carol. The server stores only a salted PBKDF2 hash.
/certlogin carol
Password of your private key 'carol':    CarolKey1
   [signing the server challenge with key 9A:41:0A:...]
Logged in as carol.
/msg bob signed in with my key
/quit
```

**Bob window:** `[carol -> bob] signed in with my key`

**Point out:** the private key password only unlocks the key file on Carol's machine; it is
never sent. The server sends a random challenge, the client signs it with RSA-PSS, and the
server checks the signature against the public key stored at registration
(`python -m json.tool $SCS_DATA/users.json` now shows `public_key_pem` for carol). A
challenge can be used only once and expires, so a recorded signature cannot be replayed.

### Step 10. Tamper detection, live (FR10, block cipher, NFR2)

**Tools window.** Start a client with `--tamper` and log in as Carol again:

```bash
python -m scs client --tamper --port $SCS_PORT --data-dir $SCS_DATA
```

```
!! --tamper: the next chat message will have one bit flipped
Connected. Type /help for the commands.
/certlogin carol
Password of your private key 'carol':    CarolKey1
Logged in as carol.
this will be tampered
!! tamper: flipped one bit of the ciphertext of this message
Disconnected from the server. Type /quit.
/quit
```

**Server window:** `WARNING ('127.0.0.1', 61234): tampered frame, connection closed`

**Alice window:** type `still working`. Bob receives it.

**Point out:** the client flips the lowest bit of the first ciphertext byte after
encryption, exactly what an attacker on the network could do. AES-GCM's tag no longer
matches, so the server refuses to decrypt, never sees a plaintext, and closes that one
connection. The other clients are not affected (NFR2). Nobody sees `this will be tampered`.

### Step 11. Wrong passwords and lockout (authentication, malicious client)

**Tools window.**

```bash
python -m scs client --port $SCS_PORT --data-dir $SCS_DATA
```

Type `/login carol` five times with the wrong password `WrongPass9`:

```
/login carol
Password for carol:      WrongPass9
Login failed: Invalid username or password
...                      (five times in all)
```

Then the **right** password:

```
/login carol
Password for carol:      CarolPass1
Login failed: Invalid username or password
/quit
```

**Server window:** `INFO password login failed for 'carol'`, six times.

**Point out:**
- After 5 failures in a row the account is locked for 5 minutes, so even the right password
  is refused. Online guessing is limited to 5 tries per 5 minutes.
- The answer is the same for a wrong password, an unknown user and a locked account, so an
  attacker learns nothing from it (not even whether `carol` exists).
- If the TA asks: the lockout is on password logins. `/certlogin carol` still works,
  because a signature cannot be guessed. Attack test 5 shows the lockout ending after
  5 minutes without waiting (the test moves the clock).
- Do this step on Carol, not on Alice or Bob, so the next steps still work. If you need
  Carol's password login again, wait 5 minutes or reset (see [Reset](#reset)).

### Step 12. Key rotation and the changed-key warning (FR8, FR9, NFR6)

Optional, about two minutes. It ends the chat sessions, so do it last.

**Server window:** press Ctrl+C (`Stopping...`). Alice and Bob print
`Disconnected from the server. Type /quit.`; type `/quit` in both.

**Tools window.**

```bash
python -m scs rotate --name server --data-dir $SCS_DATA
```

```
Password of the private key 'server':    ServerPass1
Generating a new RSA-2048 key pair...
Old fingerprint: 4C:56:65:...
New fingerprint: 68:44:9B:...
Old key archived as data/demo/keys/archive/server.20261216T212326_525327Z.pem
Clients that pinned the old key will see a fingerprint warning on reconnect.
```

**Server window:** start it again (the window shows the command):
`python -m scs server --verbose --port 5050 --data-dir data/demo`, password `ServerPass1`.

**Alice window:** start the client again (the command is on screen):

```
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
WARNING: THE KEY OF 127.0.0.1:5050 HAS CHANGED!
New fingerprint: 68:44:9B:...
Either someone is intercepting the connection, or the server key was rotated.
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
Only if you know the key was rotated: trust the new key? [y/N]
```

Answer `n` first to show that nothing is sent (`Handshake failed: ... Nothing was sent.`), then start it again and
answer `y`: here we know the key was rotated.

**Point out:** this is the man-in-the-middle defence of FR9. A man in the middle cannot
present the old key either, because `KEY_ACK` must be signed with the matching private key
(attack tests 6 and 7). Old keys are kept in `keys/archive/`.

### Not shown live

| Attack | Why not live | Where it is proved |
|---|---|---|
| Replayed frame | needs an attacker between client and server | attack test 2, `test_replayed_frame_rejected` |
| Reordered frames | same | attack test 3, `test_reordered_frames_rejected` |
| Expired session token | tokens live one hour | attack test 8, `test_expired_token_rejected` (moves the clock past the hour) |
| Man in the middle with a copied key | needs a fake server | attack test 7, `test_mitm_key_swap_detected` |
| Packet capture | optional | `sudo tcpdump -i lo0 -A port 5050` in a fifth terminal during step 5 shows only base64 ciphertext |

## The attack tests

**Tools window.**

```bash
pytest -v tests/integration/test_attacks.py
```

17 tests pass in about 12 seconds (the ten attacks, some with several cases, plus a control
test). Each one runs the real server and client over real TCP, with an attacker-controlled
`Wire` in between.

| # | Test | Attack | Defence |
|---|---|---|---|
| 1 | `test_tampered_frame_rejected` | flip a bit of a frame | GCM tag |
| 2 | `test_replayed_frame_rejected` | send a recorded frame again | sequence number in the AAD |
| 3 | `test_reordered_frames_rejected` | swap two frames | sequence number in the AAD |
| 4 | `test_chat_before_login_rejected` (5 cases) | chat or `/users` without a valid token | token check on the server |
| 5 | `test_wrong_password_and_lockout_over_network` | guess a password | same error for every failure, lockout |
| 6 | `test_server_key_change_detected` (2 cases) | another server answers at the same address | fingerprint pinning |
| 7 | `test_mitm_key_swap_detected` (2 cases) | fake server with the real public key | RSA-PSS signature in `KEY_ACK` |
| 8 | `test_expired_token_rejected` | use a token after one hour | token expiry |
| 9 | `test_password_not_in_traffic` | read the whole connection | encryption before any password |
| 10 | `test_chatlog_tamper_detected` | flip a bit in the log file | GCM tag on every log line |
| - | `test_only_the_real_private_key_passes_key_ack` | control for 7: a stolen private key would pass | shows why the key file is encrypted |

To finish, the whole suite and the linters, as CI runs them:

```bash
pytest -q
ruff check . && black --check .
```

## Reset

Between rehearsals, or to start the demo again from nothing:

```bash
scripts/demo.sh                    # deletes data/demo and opens fresh windows
```

or by hand (stop the server and clients first):

```bash
rm -rf data/demo
```

This deletes the demo's keys, accounts, pinned fingerprints and chat logs, and nothing
else. Close the old Terminal windows yourself.

## If something goes wrong

| Symptom | Fix |
|---|---|
| `Cannot listen on 127.0.0.1:5050: [Errno 48] Address already in use` | an old server is still running: Ctrl+C it, or `lsof -i :5050` to find it, or launch with `--port 5051` |
| The launcher says the port is in use | same |
| A client says `Waiting for the server...` forever | type the server password in the server window |
| `Cannot connect to 127.0.0.1:5050` | start the server first |
| `Login failed: Invalid username or password` on the right password | the account is locked (step 11) or the password is mistyped; use another account or reset |
| `Already logged in as ...` | one login per client: `/quit` and start a new client |
| `Error: wrong password or damaged file for key 'server'` at server start | the server key password is `ServerPass1`, or reset |
| `No module named scs` | run from the repository root with the venv active (`source .venv/bin/activate`) |
| Terminal.app asks for permission to be controlled | allow it, then run `scripts/demo.sh` again; or use `scripts/demo.sh --tmux` |

## Requirement map

| Requirement | Step(s) |
|---|---|
| FR1 register (password, optional public key) | 4, 9 |
| FR2 log in by password or signed challenge | 3, 4, 9 |
| FR3 private and broadcast messages | 5 |
| FR4 list online users | 6 |
| FR5 log out | `/quit` in steps 9 to 12 |
| FR6 rekey | 7 |
| FR7 encrypted history | 8 |
| FR8 key generation, storage, rotation | 1, 9, 12 |
| FR9 fingerprint pinning and change warning | 2, 12 |
| FR10 `--verbose` and `--tamper` | 4 to 7, 10 |
| NFR1 security (AES-256-GCM, RSA-2048, PBKDF2 600,000) | 1, 4, 5, 8 |
| NFR2 one failing client does not affect the others | 10 |
| NFR5 tests and linters | [The attack tests](#the-attack-tests) |
| NFR6 loud warning on a changed key | 12 |
