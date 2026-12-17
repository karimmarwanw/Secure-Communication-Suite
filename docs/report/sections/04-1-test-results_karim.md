## Test Results

The final test run was made on 17 December 2026 on Windows 11 with Python 3.11, the same version as the automatic checks on GitHub, which run the same tests on Linux for every change. All 579 tests passed in about one and a half minutes, and `ruff` and `black` reported no problems. @tab:testresults lists the tests by area, and @tab:coverage the line coverage of each package. The complete output is kept in the repository in `docs/test-results/`.

Table: Results of the final test run, by test file {#tab:testresults}

| Area | Test files | Tests | Result |
|---|---|---|---|
| Block cipher and hashing | `test_symmetric.py`, `test_worker.py`, `test_hashing.py` | 40 | All passed |
| Public key | `test_asymmetric.py` | 39 | All passed |
| Key management | `test_keystore.py`, `test_exchange.py`, `test_certificates.py` | 109 | All passed |
| Authentication | `test_passwords.py`, `test_userstore.py`, `test_sessions.py`, `test_cert_auth.py`, `test_handlers.py` | 157 | All passed |
| Networking | `test_framing.py`, `test_secure_channel.py`, `test_client.py`, `test_chatlog.py` | 66 | All passed |
| Command-line interface | `test_cli.py` | 53 | All passed |
| Integration | `test_handshake.py`, `test_server.py`, `test_chat_e2e.py` | 72 | All passed |
| Attacks | `test_attacks.py` (the ten attacks, some in several variants) | 17 | All passed |
| Project checks | `test_imports.py`, `test_build_report.py` | 26 | All passed |
| **Total** | 23 files | **579** | **All passed** |

Table: Line coverage of each package {#tab:coverage}

| Package | Statements | Not run | Coverage |
|---|---|---|---|
| `scs/crypto` (block cipher, hashing, public key) | 209 | 3 | 99% |
| `scs/keymgmt` (key storage, exchange, certificates) | 185 | 0 | 100% |
| `scs/auth` (passwords, users, sessions, certificate login) | 422 | 25 | 94% |
| `scs/net` (framing, channel, handshake, server, client, chat log) | 549 | 4 | 99% |
| `scs/__main__.py` (command-line interface) | 484 | 57 | 88% |
| Shared files (`scs/__init__.py`, `scs/config.py`, `scs/errors.py`) | 22 | 0 | 100% |
| **Total** | **1871** | **89** | **95%** |

The total coverage of 95% is above the 85% set as a requirement in the design, and every package reaches it on its own. The lines that are not run are of a few harmless kinds. In the command-line interface they are interactive paths, such as the password prompts and the handling of Ctrl+C, which the tests replace with prepared input. In the authentication and networking packages they are clean-up code for failures that are hard to cause in a test, such as a full disk while the user file is written, or a user removed while their password is being hashed, and extra type checks on input that the protocol already rejects earlier. Every security check described in the methodology is run by at least one test, usually by a negative test that shows it refuses bad input.

The number of tests matters less than what they show. Every objective of the project is covered by tests that would fail if it were not met: the attack tests show over real network connections that a changed, replayed or reordered message is refused, that a fake or changed server is detected before anything is sent, that the password and the session token never appear in the traffic, that requests without a valid token reach nobody, and that password guessing ends in a lockout. Because each defence was also removed once to see its test fail, a passing run means that the defences are in place, not only that the code runs. The tests also found real problems during development, such as the oversized digest, the expired tokens and the error reply lost on Windows, described in the section on integration, which were fixed before the final run. The remaining risks are those of the design rather than errors in the code, and they are evaluated in the next two sections.
