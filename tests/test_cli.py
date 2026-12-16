"""Tests for scs/__main__.py (Karim, task K6).

The chat tests drive the real ChatClient against a real server in a thread (the
``running_server`` fixture), so they cover the same path as the demo in PLAN.md 6.4.
"""

from __future__ import annotations

import base64
import queue
import time

import pytest

from scs import __main__ as cli
from scs.__main__ import (
    ChatShell,
    Command,
    FrameTap,
    PromptingKnownHosts,
    UsageError,
    build_parser,
    flip_ciphertext_bit,
    main,
    parse_command,
)
from scs.crypto.asymmetric import fingerprint
from scs.errors import ProtocolError
from scs.keymgmt.keystore import KeyStore, KnownHosts
from scs.net import secure_channel
from scs.net.client import ChatClient
from scs.net.server import ChatServer

PASSWORD = "Passw0rd-123"
KEY_PASSWORD = "key-password-1"
WAIT_SECONDS = 5


@pytest.fixture
def fake_getpass(monkeypatch):
    """Answers getpass prompts from a list, in order."""
    answers: list[str] = []
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": answers.pop(0))
    return answers


@pytest.fixture
def small_keys(monkeypatch, rsa_key):
    """Skip slow RSA generation: keygen and rotate get the session's test key."""
    monkeypatch.setattr(cli, "generate_rsa_keypair", lambda bits=2048: rsa_key)
    monkeypatch.setattr("scs.keymgmt.keystore.generate_rsa_keypair", lambda bits=2048: rsa_key)


# --------------------------------------------------------------------------- parsing


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("hello all", Command("say", ("hello all",))),
        ("  hi  ", Command("say", ("hi",))),
        ("/register alice", Command("register", ("alice",))),
        ("/login bob", Command("login", ("bob",))),
        ("/certlogin alice", Command("certlogin", ("alice",))),
        ("/msg bob hi there  ", Command("msg", ("bob", "hi there"))),
        ("/users", Command("users")),
        ("/rekey", Command("rekey")),
        ("/history", Command("history")),
        ("/help", Command("help")),
        ("/QUIT", Command("quit")),
        ("", None),
        ("   ", None),
    ],
)
def test_cli_parses_commands(line, expected):
    assert parse_command(line) == expected


@pytest.mark.parametrize(
    "line",
    ["/msg", "/msg bob", "/msg bob   ", "/login", "/login a b", "/users now", "/nope", "/"],
)
def test_cli_rejects_bad_commands(line):
    with pytest.raises(UsageError):
        parse_command(line)


def test_cli_parser_has_all_subcommands_and_flags():
    parser = build_parser()
    args = parser.parse_args(["client", "--port", "6000", "--verbose", "--tamper"])
    assert (args.command, args.port, args.verbose, args.tamper) == ("client", 6000, True, True)
    args = parser.parse_args(["server", "--host", "0.0.0.0"])
    assert (args.host, args.verbose) == ("0.0.0.0", False)
    assert parser.parse_args(["keygen", "--name", "server"]).name == "server"
    assert parser.parse_args(["rotate", "--name", "server"]).command == "rotate"
    with pytest.raises(SystemExit):
        parser.parse_args([])


# --------------------------------------------------------------------------- keygen / rotate


def test_cli_keygen_creates_files(tmp_path, fake_getpass, small_keys, rsa_key, capsys):
    fake_getpass.extend([KEY_PASSWORD, KEY_PASSWORD])
    assert main(["keygen", "--name", "server", "--data-dir", str(tmp_path)]) == 0

    private_pem = (tmp_path / "keys" / "server.pem").read_bytes()
    assert private_pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert (tmp_path / "keys" / "server.pub.pem").is_file()
    loaded = KeyStore(str(tmp_path / "keys")).load_private_key("server", KEY_PASSWORD)
    assert loaded == rsa_key
    assert fingerprint(rsa_key) in capsys.readouterr().out


def test_cli_keygen_refuses_existing_key(tmp_path, fake_getpass, small_keys, capsys):
    fake_getpass.extend([KEY_PASSWORD, KEY_PASSWORD])
    main(["keygen", "--name", "server", "--data-dir", str(tmp_path)])
    before = (tmp_path / "keys" / "server.pem").read_bytes()
    assert main(["keygen", "--name", "server", "--data-dir", str(tmp_path)]) == 1
    assert "rotate" in capsys.readouterr().out
    assert (tmp_path / "keys" / "server.pem").read_bytes() == before


@pytest.mark.parametrize("answers", [["one-password", "another"], ["", ""]])
def test_cli_keygen_needs_matching_password(tmp_path, fake_getpass, small_keys, answers):
    fake_getpass.extend(answers)
    assert main(["keygen", "--name", "server", "--data-dir", str(tmp_path)]) == 1
    assert not (tmp_path / "keys" / "server.pem").exists()


def test_cli_rotate_archives_old_key(tmp_path, fake_getpass, rsa_key, other_rsa_key, monkeypatch):
    keystore = KeyStore(str(tmp_path / "keys"))
    keystore.save_keypair("server", rsa_key, KEY_PASSWORD)
    monkeypatch.setattr(
        "scs.keymgmt.keystore.generate_rsa_keypair", lambda bits=2048: other_rsa_key
    )
    fake_getpass.append(KEY_PASSWORD)

    assert main(["rotate", "--name", "server", "--data-dir", str(tmp_path)]) == 0
    assert keystore.load_public_key("server") == other_rsa_key.publickey()
    assert len(keystore.list_versions("server")) == 1


def test_cli_rotate_wrong_password_changes_nothing(tmp_path, fake_getpass, rsa_key, capsys):
    keystore = KeyStore(str(tmp_path / "keys"))
    keystore.save_keypair("server", rsa_key, KEY_PASSWORD)
    fake_getpass.append("wrong password")
    assert main(["rotate", "--name", "server", "--data-dir", str(tmp_path)]) == 1
    assert "Error" in capsys.readouterr().out
    assert keystore.list_versions("server") == []


def test_cli_rotate_missing_key(tmp_path, capsys):
    assert main(["rotate", "--name", "server", "--data-dir", str(tmp_path)]) == 1
    assert "keygen" in capsys.readouterr().out


# --------------------------------------------------------------------------- server command


def test_cli_server_starts_and_stops(tmp_path, fake_getpass, rsa_key, monkeypatch, capsys):
    KeyStore(str(tmp_path / "keys")).save_keypair("server", rsa_key, KEY_PASSWORD)
    fake_getpass.append(KEY_PASSWORD)

    def stop_at_once(self):
        raise KeyboardInterrupt

    monkeypatch.setattr(ChatServer, "serve_forever", stop_at_once)
    args = ["server", "--port", "0", "--data-dir", str(tmp_path)]
    assert main(args) == 0
    assert fingerprint(rsa_key) in capsys.readouterr().out


def test_cli_server_wrong_key_password(tmp_path, fake_getpass, rsa_key, capsys):
    KeyStore(str(tmp_path / "keys")).save_keypair("server", rsa_key, KEY_PASSWORD)
    fake_getpass.append("wrong password")
    assert main(["server", "--port", "0", "--data-dir", str(tmp_path)]) == 1
    assert "Error" in capsys.readouterr().out


# --------------------------------------------------------------------------- known hosts


@pytest.mark.parametrize(
    ("pinned", "answer", "expected"),
    [
        (None, "y", "new"),
        ("AA:BB", "y", "new"),  # changed key, user confirms the rotation
        ("AA:BB", "n", "mismatch"),
        ("CC:DD", "", "match"),
    ],
)
def test_cli_known_hosts_prompt(tmp_path, pinned, answer, expected):
    path = str(tmp_path / "known_hosts.json")
    if pinned:
        KnownHosts(path).remember("127.0.0.1", 5050, pinned)
    lines: list[str] = []
    hosts = PromptingKnownHosts(path, ask=lambda prompt: answer, out=lines.append)
    assert hosts.check("127.0.0.1", 5050, "CC:DD") == expected
    if expected == "mismatch" or pinned == "AA:BB":
        assert any("HAS CHANGED" in line for line in lines)


def test_cli_known_hosts_refuse_new_server(tmp_path):
    hosts = PromptingKnownHosts(
        str(tmp_path / "kh.json"), ask=lambda prompt: "n", out=lambda line: None
    )
    with pytest.raises(ProtocolError):
        hosts.check("127.0.0.1", 5050, "CC:DD")


# --------------------------------------------------------------------------- tamper tap


def test_cli_flip_changes_exactly_one_bit():
    ct = base64.b64encode(b"\x00\xff\x10").decode()
    frame = {"type": "ENC", "seq": 1, "nonce": "n", "ct": ct, "tag": "t"}
    flipped = flip_ciphertext_bit(frame)
    assert base64.b64decode(flipped["ct"]) == b"\x01\xff\x10"
    assert frame["ct"] == ct  # the original is untouched


def test_cli_tap_restores_frame_functions():
    send, recv = secure_channel.send_frame, secure_channel.recv_frame
    with FrameTap(lambda line: None, verbose=True).install():
        assert secure_channel.send_frame is not send
    assert (secure_channel.send_frame, secure_channel.recv_frame) == (send, recv)


# --------------------------------------------------------------------------- chat shell


class Terminal:
    """A ChatShell on a real ChatClient, with scripted passwords and captured output."""

    def __init__(self, server, tmp_path, *, tap=None, verbose=False, tamper=False):
        self.lines: queue.Queue[str] = queue.Queue()
        self.seen: list[str] = []
        self.passwords: list[str] = []
        self.client = ChatClient(
            server.host, server.port, known_hosts=KnownHosts(str(tmp_path / "kh.json"))
        )
        self.client.connect()
        if tap is not None:
            tap.only = self.client._channel.sock
        self.shell = ChatShell(
            self.client,
            keystore=KeyStore(str(tmp_path / "keys")),
            log_dir=tmp_path / "logs",
            ask_password=lambda prompt: self.passwords.pop(0),
            out=self.lines.put,
            tap=tap,
            verbose=verbose,
            tamper=tamper,
        )

    def type(self, line: str, *passwords: str) -> None:
        self.passwords.extend(passwords)
        assert self.shell.handle_line(line)

    def output(self) -> str:
        while not self.lines.empty():
            self.seen.append(self.lines.get())
        return "\n".join(self.seen)

    def wait_for(self, text: str) -> str:
        deadline = time.monotonic() + WAIT_SECONDS
        while time.monotonic() < deadline:
            if text in self.output():
                return self.output()
            time.sleep(0.02)
        raise AssertionError(f"{text!r} not shown; output was:\n{self.output()}")

    def sign_up(self, name: str) -> None:
        self.type(f"/register {name}", PASSWORD, PASSWORD)
        self.type(f"/login {name}", PASSWORD)
        self.wait_for(f"Logged in as {name}")


@pytest.fixture
def terminal(running_server, tmp_path):
    terminals: list[Terminal] = []

    def make(**kwargs):
        term = Terminal(running_server, tmp_path, **kwargs)
        terminals.append(term)
        return term

    yield make
    for term in terminals:
        term.shell.close()


def test_cli_chat_between_two_users(terminal):
    alice, bob = terminal(), terminal()
    alice.sign_up("alice")
    bob.sign_up("bob")

    alice.type("/msg bob hi bob")
    bob.wait_for("[alice -> bob] hi bob")
    bob.type("hello everyone")
    alice.wait_for("[bob -> everyone] hello everyone")

    alice.type("/users")
    alice.wait_for("Online: alice, bob")
    alice.type("/rekey")
    alice.type("/msg bob after rekey")
    bob.wait_for("after rekey")


def test_cli_commands_need_login(terminal):
    term = terminal()
    for line in ("hello", "/msg bob hi", "/users", "/rekey", "/history"):
        term.type(line)
    assert term.output().count("Log in first") == 5


def test_cli_wrong_password_and_lockout(terminal):
    term = terminal()
    term.type("/register carol", PASSWORD, PASSWORD)
    for _ in range(5):
        term.type("/login carol", "wrong-password-1")
    term.type("/login carol", PASSWORD)  # locked now, even with the right password
    assert term.output().count("Login failed") == 6
    assert "Logged in" not in term.output()


def test_cli_register_rejects_weak_password(terminal):
    term = terminal()
    term.type("/register dave", "short", "short")
    assert "Registration failed" in term.output()
    term.type("/register dave", PASSWORD, "different-1")
    assert "do not match" in term.output()


def test_cli_cannot_log_in_twice(terminal):
    term = terminal()
    term.sign_up("erin")
    term.type("/login erin", PASSWORD)
    assert "Already logged in as erin" in term.output()


def test_cli_certificate_login(terminal, tmp_path, rsa_key):
    KeyStore(str(tmp_path / "keys")).save_keypair("frank", rsa_key, KEY_PASSWORD)
    term = terminal(verbose=True)
    term.type("/register frank", PASSWORD, PASSWORD)
    assert "Attaching your public key" in term.output()
    term.type("/certlogin frank", KEY_PASSWORD)
    term.wait_for("Logged in as frank")
    assert "signing the server challenge" in term.output()


def test_cli_certificate_login_without_key(terminal):
    term = terminal()
    term.type("/certlogin grace")
    assert "keygen --name grace" in term.output()
    assert term.shell.username is None


def test_cli_verbose_shows_crypto(running_server, terminal):
    tap = FrameTap(lambda line: None, verbose=True)
    with tap.install():
        alice = terminal(tap=tap, verbose=True)
        tap.out = alice.lines.put
        bob = terminal()
        alice.sign_up("alice")
        bob.sign_up("bob")
        alice.type("/msg bob secret text")
        bob.wait_for("secret text")
        bob.type("/msg alice reply")
        out = alice.wait_for("[bob -> alice] reply")
    assert "-> ENC seq=" in out and "nonce=" in out and "tag=" in out
    assert "<- ENC seq=" in out
    assert "SHA-256(text) =" in out and "OK]" in out
    assert "secret text" not in "\n".join(line for line in out.splitlines() if "ENC" in line)


def test_cli_tamper_message_is_rejected(running_server, terminal):
    bob = terminal()
    bob.sign_up("bob")
    tap = FrameTap(lambda line: None, verbose=False)
    with tap.install():
        mallory = terminal(tap=tap, tamper=True)
        tap.out = mallory.lines.put
        mallory.sign_up("mallory")
        mallory.type("/msg bob changed on the way")
        mallory.wait_for("Disconnected from the server")
        assert "tamper: flipped one bit" in mallory.output()
        mallory.type("/users")
        assert "Not connected" in mallory.output()
    bob.type("/users")
    out = bob.wait_for("Online:")
    assert "changed on the way" not in out


def test_cli_history_without_chat_log(terminal, monkeypatch):
    """EncryptedChatLog (Mohammed) may not be merged yet: /history says so, chat still works."""

    def not_built(*args, **kwargs):
        raise NotImplementedError

    monkeypatch.setattr(cli, "EncryptedChatLog", not_built)
    term = terminal()
    term.sign_up("henry")
    term.type("/history")
    assert "/history is off" in term.output()
    assert "Chat history is not available" in term.output()


def test_cli_history_shows_messages(terminal, monkeypatch):
    class MemoryLog:
        def __init__(self, path, password):
            self.entries = []

        def append(self, entry):
            self.entries.append(entry)

        def read_all(self):
            return list(self.entries)

    monkeypatch.setattr(cli, "EncryptedChatLog", MemoryLog)
    alice, bob = terminal(), terminal()
    alice.sign_up("alice")
    bob.sign_up("bob")
    alice.type("/msg bob first")
    bob.wait_for("first")
    bob.type("/msg alice second")
    alice.wait_for("second")
    alice.type("/history")
    out = alice.output()
    assert "  [alice -> bob] first" in out
    assert "  [bob -> alice] second" in out


def test_cli_history_after_password_and_certificate_logins(terminal, tmp_path, rsa_key):
    """/login keys the log with the account password, /certlogin with the private-key
    password: each gets its own file, so /history works after either one."""
    KeyStore(str(tmp_path / "keys")).save_keypair("ivy", rsa_key, KEY_PASSWORD)
    first = terminal()
    first.sign_up("ivy")
    first.type("by password")
    first.shell.close()

    second = terminal()
    second.type("/certlogin ivy", KEY_PASSWORD)
    second.wait_for("Logged in as ivy")
    second.type("/history")
    assert "No messages yet" in second.output()
    second.type("by key")
    second.type("/history")
    out = second.output()
    assert "[ivy -> everyone] by key" in out and "by password" not in out
    assert "/history is off" not in out
    second.shell.close()

    third = terminal()
    third.type("/login ivy", PASSWORD)
    third.wait_for("Logged in as ivy")
    third.type("/history")
    out = third.output()
    assert "[ivy -> everyone] by password" in out and "by key" not in out
    assert "/history is off" not in out
    assert (tmp_path / "logs" / "ivy.log").exists()
    assert (tmp_path / "logs" / "ivy.cert.log").exists()


# --------------------------------------------------------------------------- whole client command


def test_cli_client_command_runs_the_demo(running_server, tmp_path, monkeypatch, capsys):
    """python -m scs client: trust prompt, register, login, chat, /users, /quit."""
    printed: list[str] = []

    def read_output() -> str:
        printed.append(capsys.readouterr().out)
        return "".join(printed)

    script = iter(["y", "/register ivan", "/login ivan", "hello", "/users", "/quit"])

    def fake_input(prompt=""):
        line = next(script)
        if line == "/quit":  # wait for the /users answer from the receiving thread
            deadline = time.monotonic() + WAIT_SECONDS
            while "Online:" not in read_output() and time.monotonic() < deadline:
                time.sleep(0.02)
        return line

    monkeypatch.setattr("builtins.input", fake_input)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": PASSWORD)
    args = ["client", "--port", str(running_server.port), "--data-dir", str(tmp_path)]
    args.append("--verbose")

    assert main(args) == 0
    out = read_output()
    assert "New server" in out
    assert "Logged in as ivan" in out
    assert "Online: ivan" in out
    assert "-> ENC seq=" in out

    # Second run: the key is pinned now, no question asked.
    script = iter(["/quit"])
    assert main(args) == 0
    out = read_output()
    assert "matches the pinned key" in out


def test_cli_client_cannot_connect(tmp_path, capsys):
    args = ["client", "--port", "1", "--data-dir", str(tmp_path)]
    assert main(args) == 1
    assert "Cannot connect" in capsys.readouterr().out


def test_cli_client_warns_about_changed_server_key(running_server, tmp_path, monkeypatch, capsys):
    KnownHosts(str(tmp_path / "known_hosts.json")).remember(
        running_server.host, running_server.port, "00:11:22"
    )
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    args = ["client", "--port", str(running_server.port), "--data-dir", str(tmp_path)]
    assert main(args) == 1
    out = capsys.readouterr().out
    assert "HAS CHANGED" in out and "Handshake failed" in out
