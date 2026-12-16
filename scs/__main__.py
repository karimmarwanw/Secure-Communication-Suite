"""Command-line entry point: ``python -m scs keygen|rotate|server|client`` (Karim, task K6).

Inside the client: /register /login /certlogin /msg <user> <text> /users /rekey /history /quit

``--verbose`` prints what the crypto is doing: the encrypted frames (sequence number, nonce,
ciphertext, tag), the server fingerprint and the SHA-256 checks. ``--tamper`` flips one bit of
the ciphertext of the next chat message, to show that the server rejects it.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import getpass
import logging
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from scs.auth.sessions import SessionManager
from scs.auth.userstore import UserStore
from scs.config import DATA_DIR, DEFAULT_HOST, DEFAULT_PORT, RSA_KEY_BITS
from scs.crypto.asymmetric import fingerprint, generate_rsa_keypair
from scs.crypto.hashing import sha256_hex
from scs.errors import (
    AuthenticationError,
    IntegrityError,
    KeyStoreError,
    ProtocolError,
    RegistrationError,
    SCSError,
)
from scs.keymgmt.keystore import KeyStore, KnownHosts
from scs.net import secure_channel
from scs.net.chatlog import EncryptedChatLog
from scs.net.client import ChatClient
from scs.net.protocol import AUTH_FAIL, BROADCAST, ERROR, USERS
from scs.net.server import SERVER_KEY_NAME, ChatServer

HELP = """Commands:
  /register <user>         create an account (attaches your key pair if you made one
                           with: python -m scs keygen --name <user>)
  /login <user>            log in with a password
  /certlogin <user>        log in by signing a challenge with your private key
  /msg <user> <text>       private message
  <text>                   message to everyone online
  /users                   who is online
  /rekey                   change the channel keys now
  /history                 show your decrypted chat history
  /help                    this list
  /quit                    log out and leave"""

COMMANDS_WITH_USER = ("register", "login", "certlogin")
COMMANDS_WITHOUT_ARGS = ("users", "rekey", "history", "help", "quit")
SHORT = 24  # characters of base64 shown in verbose output


# --------------------------------------------------------------------------- parsing


class UsageError(ValueError):
    """A command line typed in the client is not valid."""


@dataclass(frozen=True)
class Command:
    """One parsed client line. ``name`` is "say" for a plain message to everyone."""

    name: str
    args: tuple[str, ...] = field(default=())


def parse_command(line: str) -> Command | None:
    """Turn a typed line into a Command. None for an empty line. UsageError if invalid."""
    line = line.strip()
    if not line:
        return None
    if not line.startswith("/"):
        return Command("say", (line,))
    name, _, rest = line[1:].partition(" ")
    name, rest = name.lower(), rest.strip()
    if name in COMMANDS_WITH_USER:
        if not rest or " " in rest:
            raise UsageError(f"usage: /{name} <user>")
        return Command(name, (rest,))
    if name == "msg":
        to, _, text = rest.partition(" ")
        if not to or not text.strip():
            raise UsageError("usage: /msg <user> <text>")
        return Command("msg", (to, text.strip()))
    if name in COMMANDS_WITHOUT_ARGS:
        if rest:
            raise UsageError(f"/{name} takes no arguments")
        return Command(name)
    raise UsageError(f"unknown command /{name}, type /help")


# --------------------------------------------------------------------------- argparse


def build_parser() -> argparse.ArgumentParser:
    """Build the argparse parser with the keygen, rotate, server and client subcommands."""
    parser = argparse.ArgumentParser(prog="scs", description="Secure Communication Suite")
    sub = parser.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--data-dir", default=DATA_DIR, help=f"folder for keys, users and logs (default {DATA_DIR})"
    )

    keygen = sub.add_parser(
        "keygen", parents=[common], help="create a key pair (asks for a password)"
    )
    keygen.add_argument("--name", required=True)
    keygen.add_argument("--bits", type=int, default=RSA_KEY_BITS, choices=(2048, 3072, 4096))

    rotate = sub.add_parser("rotate", parents=[common], help="rotate a key pair")
    rotate.add_argument("--name", required=True)
    rotate.add_argument("--bits", type=int, default=RSA_KEY_BITS, choices=(2048, 3072, 4096))

    server = sub.add_parser("server", parents=[common], help="run the chat server")
    server.add_argument("--host", default=DEFAULT_HOST)
    server.add_argument("--port", type=int, default=DEFAULT_PORT)
    server.add_argument("--verbose", action="store_true", help="show the encrypted frames")

    client = sub.add_parser("client", parents=[common], help="run the chat client")
    client.add_argument("--host", default=DEFAULT_HOST)
    client.add_argument("--port", type=int, default=DEFAULT_PORT)
    client.add_argument("--verbose", action="store_true", help="show the crypto at work")
    client.add_argument(
        "--tamper", action="store_true", help="flip one bit of the next chat message"
    )

    return parser


def _paths(args: argparse.Namespace) -> dict[str, Path]:
    base = Path(args.data_dir)
    return {
        "keys": base / "keys",
        "users": base / "users.json",
        "known_hosts": base / "known_hosts.json",
        "logs": base / "logs",
    }


def _new_password(prompt: str) -> str | None:
    """Ask twice. None (after printing why) if empty or the two do not match."""
    first = getpass.getpass(prompt)
    if not first:
        print("The password must not be empty.")
        return None
    if getpass.getpass("Repeat it: ") != first:
        print("The passwords do not match.")
        return None
    return first


# --------------------------------------------------------------------------- keygen / rotate


def cmd_keygen(args: argparse.Namespace) -> int:
    """Create a password-protected key pair in data/keys."""
    keystore = KeyStore(str(_paths(args)["keys"]))
    try:
        if keystore.exists(args.name):
            print(f"A key pair named {args.name!r} already exists. To replace it, run:")
            print(f"  python -m scs rotate --name {args.name}")
            return 1
        password = _new_password(f"Password to protect the private key {args.name!r}: ")
        if password is None:
            return 1
        print(f"Generating an RSA-{args.bits} key pair...")
        key = generate_rsa_keypair(args.bits)
        keystore.save_keypair(args.name, key, password)
    except KeyStoreError as exc:
        print(f"Error: {exc}")
        return 1
    folder = _paths(args)["keys"]
    print(f"Private key: {folder / (args.name + '.pem')}  (PKCS#8, scrypt + AES-256-CBC)")
    print(f"Public key:  {folder / (args.name + '.pub.pem')}")
    print(f"Fingerprint: {fingerprint(key)}")
    return 0


def cmd_rotate(args: argparse.Namespace) -> int:
    """Rotate a key pair, archiving the old one."""
    keystore = KeyStore(str(_paths(args)["keys"]))
    try:
        if not keystore.exists(args.name):
            print(f"No key pair named {args.name!r}. Create one with:")
            print(f"  python -m scs keygen --name {args.name}")
            return 1
        old_fp = fingerprint(keystore.load_public_key(args.name))
        password = getpass.getpass(f"Password of the private key {args.name!r}: ")
        print(f"Generating a new RSA-{args.bits} key pair...")
        new_key = keystore.rotate_keypair(args.name, password, args.bits)
        versions = keystore.list_versions(args.name)
    except KeyStoreError as exc:
        print(f"Error: {exc}")
        return 1
    print(f"Old fingerprint: {old_fp}")
    print(f"New fingerprint: {fingerprint(new_key)}")
    print(f"Old key archived as {_paths(args)['keys'] / 'archive' / versions[0]}")
    if args.name == SERVER_KEY_NAME:
        print("Clients that pinned the old key will see a fingerprint warning on reconnect.")
    return 0


# --------------------------------------------------------------------------- verbose / tamper


def _short(value: object) -> str:
    text = str(value)
    return text if len(text) <= SHORT else text[:SHORT] + "..."


def flip_ciphertext_bit(frame: dict) -> dict:
    """Return a copy of an ENC frame with the lowest bit of the first ciphertext byte flipped."""
    raw = bytearray(base64.b64decode(frame["ct"]))
    raw[0] ^= 0x01
    return {**frame, "ct": base64.b64encode(bytes(raw)).decode("ascii")}


class FrameTap:
    """Watches the encrypted frames that SecureChannel sends and receives.

    While installed, it replaces send_frame / recv_frame inside scs.net.secure_channel, so
    it sees exactly the bytes that go over the network. With ``only`` set, it touches only
    that one socket (useful when a server runs in the same process, as in the tests)."""

    def __init__(self, out: Callable[[str], None], *, verbose: bool) -> None:
        self.out = out
        self.verbose = verbose
        self.only = None  # a socket, or None for every socket
        self._tamper_next = False
        self._lock = threading.Lock()

    def arm_tamper(self) -> None:
        """Flip one bit of the next encrypted frame that is sent."""
        with self._lock:
            self._tamper_next = True

    @contextlib.contextmanager
    def install(self) -> Iterator[FrameTap]:
        """Patch the frame functions for the duration of the with block."""
        original_send = secure_channel.send_frame
        original_recv = secure_channel.recv_frame

        def send(sock, obj: dict) -> None:
            if self._watching(sock) and obj.get("type") == "ENC":
                with self._lock:
                    tamper, self._tamper_next = self._tamper_next, False
                if tamper:
                    obj = flip_ciphertext_bit(obj)
                    self.out("!! tamper: flipped one bit of the ciphertext of this message")
                if self.verbose:
                    self.out(self._describe("->", sock, obj))
            original_send(sock, obj)

        def recv(sock) -> dict:
            obj = original_recv(sock)
            if self.verbose and self._watching(sock) and obj.get("type") == "ENC":
                self.out(self._describe("<-", sock, obj))
            return obj

        secure_channel.send_frame = send
        secure_channel.recv_frame = recv
        try:
            yield self
        finally:
            secure_channel.send_frame = original_send
            secure_channel.recv_frame = original_recv

    def _watching(self, sock) -> bool:
        return self.only is None or sock is self.only

    def _describe(self, arrow: str, sock, frame: dict) -> str:
        peer = ""
        if self.only is None:  # the server: say which client
            with contextlib.suppress(OSError):
                host, port = sock.getpeername()[:2]
                peer = f"{host}:{port} "
        ct_bytes = len(base64.b64decode(frame.get("ct", "")))
        return (
            f"   [{peer}{arrow} ENC seq={frame.get('seq')} nonce={_short(frame.get('nonce'))} "
            f"ct={_short(frame.get('ct'))} ({ct_bytes} B) tag={_short(frame.get('tag'))}]"
        )


class PromptingKnownHosts(KnownHosts):
    """KnownHosts that asks the user before trusting a new or changed server key.

    The handshake pins the key itself (KnownHosts.remember) and only after the server has
    proved it owns the key, so answering "new" here is enough to trust it."""

    def __init__(
        self,
        path: str,
        *,
        ask: Callable[[str], str],
        out: Callable[[str], None],
        verbose: bool = False,
    ) -> None:
        super().__init__(path)
        self._ask = ask
        self._out = out
        self._verbose = verbose

    def check(self, host: str, port: int, fp: str) -> str:
        result = super().check(host, port, fp)
        if result == "match":
            if self._verbose:
                self._out(f"   [server fingerprint {fp} matches the pinned key]")
            return result
        if result == "new":
            self._out(f"New server {host}:{port}, fingerprint {fp}")
            if not _yes(self._ask("Trust this server? [y/N] ")):
                raise ProtocolError("server not trusted, nothing was sent")
            return result
        self._out("!" * 64)
        self._out(f"WARNING: THE KEY OF {host}:{port} HAS CHANGED!")
        self._out(f"New fingerprint: {fp}")
        self._out("Either someone is intercepting the connection, or the server key was rotated.")
        self._out("!" * 64)
        if _yes(self._ask("Only if you know the key was rotated: trust the new key? [y/N] ")):
            return "new"  # the handshake replaces the pinned key once the server proves it
        return result


def _yes(answer: str) -> bool:
    return answer.strip().lower() in ("y", "yes")


# --------------------------------------------------------------------------- client shell


class ChatShell:
    """The interactive part of the client: runs typed commands against a connected ChatClient.

    register() and login() wait for their own answer, so the receiving thread is started
    only after the first successful login."""

    def __init__(
        self,
        client: ChatClient,
        *,
        keystore: KeyStore,
        log_dir: Path,
        ask_password: Callable[[str], str] | None = None,
        out: Callable[[str], None] = print,
        tap: FrameTap | None = None,
        verbose: bool = False,
        tamper: bool = False,
    ) -> None:
        self.client = client
        self.keystore = keystore
        self.log_dir = log_dir
        self.ask_password = ask_password or (lambda prompt: getpass.getpass(prompt))
        self.tap = tap
        self.verbose = verbose
        self.tamper = tamper
        self.username: str | None = None
        self.connected = True
        self._log: EncryptedChatLog | None = None
        self._log_name: str | None = None
        self._log_lock = threading.Lock()
        self._out_lock = threading.Lock()
        self._raw_out = out
        self._listener: threading.Thread | None = None

    def out(self, text: str) -> None:
        """Print one line; safe from the receiving thread."""
        with self._out_lock:
            self._raw_out(text)

    def handle_line(self, line: str) -> bool:
        """Run one typed line. Returns False when the user wants to leave."""
        try:
            command = parse_command(line)
        except UsageError as exc:
            self.out(str(exc))
            return True
        if command is None:
            return True
        if command.name == "quit":
            return False
        if command.name == "help":
            self.out(HELP)
            return True
        if not self.connected:
            self.out("Not connected to the server any more. Type /quit.")
            return True
        handler = getattr(self, f"_do_{command.name}")
        try:
            handler(*command.args)
        except OSError:
            self.connected = False
            self.out("The connection to the server is closed. Type /quit.")
        except SCSError as exc:
            self.out(f"Error: {exc}")
        return True

    def run(self, read_line: Callable[[], str] | None = None) -> None:
        """Read and run lines (default: input()) until /quit or end of input."""
        read_line = read_line or input
        self.out("Connected. Type /help for the commands.")
        while True:
            try:
                line = read_line()
            except (EOFError, KeyboardInterrupt):
                break
            if not self.handle_line(line):
                break

    def close(self) -> None:
        """Log out and close the connection."""
        self.connected = False  # we are leaving: no "disconnected" notice
        self.client.close()
        if self._listener is not None:
            self._listener.join(timeout=5)

    # ------------------------------------------------------------ commands

    def _do_register(self, username: str) -> None:
        if self._logged_in():
            return
        password = self.ask_password(f"New password for {username}: ")
        if self.ask_password("Repeat it: ") != password:
            self.out("The passwords do not match.")
            return
        public_key = None
        if self._has_key(username):
            public_key = self.keystore.load_public_key(username)
            self.out(f"Attaching your public key {fingerprint(public_key)} for /certlogin.")
        try:
            self.client.register(username, password, public_key)
        except RegistrationError as exc:
            self.out(f"Registration failed: {exc}")
            return
        self.out(f"Registered {username}. The server stores only a salted PBKDF2 hash.")
        self.out(f"Now log in with /login {username}")

    def _do_login(self, username: str) -> None:
        if self._logged_in():
            return
        password = self.ask_password(f"Password for {username}: ")
        try:
            self.client.login(username, password)
        except AuthenticationError as exc:
            self.out(f"Login failed: {exc}")
            return
        self._start_session(username, password)

    def _do_certlogin(self, username: str) -> None:
        if self._logged_in():
            return
        if not self._has_key(username):
            self.out(f"No key pair named {username!r}. Create one with:")
            self.out(f"  python -m scs keygen --name {username}   (then /register {username})")
            return
        password = self.ask_password(f"Password of your private key {username!r}: ")
        try:
            private_key = self.keystore.load_private_key(username, password)
        except KeyStoreError as exc:
            self.out(f"Cannot open your key: {exc}")
            return
        if self.verbose:
            self.out(f"   [signing the server challenge with key {fingerprint(private_key)}]")
        try:
            self.client.login_with_certificate(username, private_key)
        except AuthenticationError as exc:
            self.out(f"Login failed: {exc}")
            return
        # The log is keyed with the private-key password here, so it gets its own file.
        self._start_session(username, password, log_name=f"{username}.cert.log")

    def _do_say(self, text: str) -> None:
        self._send(text, None)

    def _do_msg(self, to: str, text: str) -> None:
        self._send(text, to)

    def _do_users(self) -> None:
        if self._need_login():
            self.client.request_users()

    def _do_rekey(self) -> None:
        if self._need_login():
            self.client.rekey()
            self.out("Channel keys changed (HKDF of the old keys, both directions).")

    def _do_history(self) -> None:
        if not self._need_login():
            return
        if self._log is None:
            self.out("Chat history is not available.")
            return
        with self._log_lock:
            entries = self._log.read_all()
        if not entries:
            self.out("No messages yet.")
        for entry in entries:
            self.out(f"  {_format_entry(entry)}")
        self.out(f"(decrypted from {self._log_path()}; the file itself is ciphertext)")

    # ------------------------------------------------------------ helpers

    def _send(self, text: str, to: str | None) -> None:
        if not self._need_login():
            return
        if self.verbose:
            self.out(f"   [SHA-256(text) = {_short(sha256_hex(text.encode('utf-8')))}]")
        if self.tamper and self.tap is not None:
            self.tamper = False  # only once
            self.tap.arm_tamper()
        self.client.send_chat(text, to)
        self._remember({"from": self.username, "to": to, "text": text})

    def _logged_in(self) -> bool:
        if self.username is not None:
            self.out(f"Already logged in as {self.username}. Restart the client to switch.")
            return True
        return False

    def _need_login(self) -> bool:
        if self.username is None:
            self.out("Log in first: /login <user> or /certlogin <user>")
            return False
        return True

    def _has_key(self, username: str) -> bool:
        try:
            return self.keystore.exists(username)
        except KeyStoreError:
            return False  # not a valid key name

    def _start_session(self, username: str, password: str, *, log_name: str | None = None) -> None:
        """Each login method keys its chat log with a different password (account password
        for /login, private-key password for /certlogin), so each one uses its own file."""
        self.username = username
        self._log_name = log_name or f"{username}.log"
        self.out(f"Logged in as {username}.")
        self._open_log(password)
        self._listener = threading.Thread(target=self._listen, daemon=True)
        self._listener.start()

    def _log_path(self) -> Path:
        return self.log_dir / (self._log_name or f"{self.username}.log")

    def _open_log(self, password: str) -> None:
        try:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            self._log = EncryptedChatLog(str(self._log_path()), password)
        except NotImplementedError:
            self.out("(chat history is not built yet, /history is off)")
        except (SCSError, OSError) as exc:
            self.out(f"(cannot open the chat history: {exc}; /history is off)")

    def _remember(self, entry: dict) -> None:
        if self._log is None:
            return
        try:
            with self._log_lock:
                self._log.append(entry)
        except (NotImplementedError, SCSError, OSError) as exc:
            self._log = None
            self.out(f"(cannot write the chat history: {exc}; /history is off)")

    def _listen(self) -> None:
        try:
            self.client.receive_loop(self._on_message)
        except IntegrityError:
            self.out("!! message rejected: integrity check failed. Connection closed.")
        except ProtocolError as exc:
            self.out(f"!! protocol error: {exc}. Connection closed.")
        except OSError:
            pass
        if self.connected:
            self.connected = False
            self.out("Disconnected from the server. Type /quit.")

    def _on_message(self, msg: dict) -> None:
        kind = msg.get("type")
        if kind == BROADCAST:
            if self.verbose:
                self.out(f"   [SHA-256 {_short(msg.get('sha256'))} OK]")
            self.out(_format_entry(msg))
            self._remember({k: msg.get(k) for k in ("from", "to", "text", "ts")})
        elif kind == USERS:
            self.out("Online: " + ", ".join(msg.get("users") or []))
        elif kind in (ERROR, AUTH_FAIL):
            self.out(f"Server: {msg.get('reason')}")
        elif self.verbose:
            self.out(f"   [unexpected message {kind!r}]")


def _format_entry(entry: dict) -> str:
    to = entry.get("to")
    where = "everyone" if to is None else to
    return f"[{entry.get('from')} -> {where}] {entry.get('text')}"


# --------------------------------------------------------------------------- server / client


def cmd_server(args: argparse.Namespace) -> int:
    """Start the chat server."""
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    paths = _paths(args)
    keystore = KeyStore(str(paths["keys"]))
    try:
        if keystore.exists(SERVER_KEY_NAME):
            password = getpass.getpass("Password of the server private key: ")
        else:
            print("No server key yet, creating one (or run: python -m scs keygen --name server).")
            password = _new_password("Password to protect the new server key: ")
            if password is None:
                return 1
        server = ChatServer(
            args.host,
            args.port,
            keystore,
            UserStore(str(paths["users"])),
            SessionManager(),
            password,
        )
        fp = fingerprint(keystore.load_public_key(SERVER_KEY_NAME))
    except KeyStoreError as exc:
        print(f"Error: {exc}")
        return 1
    except OSError as exc:
        print(f"Cannot listen on {args.host}:{args.port}: {exc}")
        return 1
    print(f"Listening on {server.host}:{server.port}")
    print(f"Server fingerprint: {fp}")
    print("Press Ctrl+C to stop.")
    tap = FrameTap(print, verbose=args.verbose)
    with tap.install():
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nStopping...")
        finally:
            server.shutdown()
    return 0


def cmd_client(args: argparse.Namespace) -> int:
    """Start the interactive chat client loop."""
    paths = _paths(args)
    try:
        known_hosts = PromptingKnownHosts(
            str(paths["known_hosts"]), ask=input, out=print, verbose=args.verbose
        )
    except KeyStoreError as exc:
        print(f"Error: {exc}")
        return 1
    client = ChatClient(args.host, args.port, known_hosts=known_hosts)
    tap = FrameTap(print, verbose=args.verbose)
    with tap.install():
        try:
            client.connect()
        except OSError as exc:
            print(f"Cannot connect to {args.host}:{args.port}: {exc}")
            return 1
        except SCSError as exc:
            print(f"Handshake failed: {exc}")
            return 1
        # ChatClient has no public accessor for its socket; the tap must watch only ours.
        tap.only = client._channel.sock
        if args.verbose:
            print("   [handshake done: RSA-OAEP session key, HKDF channel keys, AES-256-GCM]")
        if args.tamper:
            print("!! --tamper: the next chat message will have one bit flipped")
        shell = ChatShell(
            client,
            keystore=KeyStore(str(paths["keys"])),
            log_dir=paths["logs"],
            tap=tap,
            verbose=args.verbose,
            tamper=args.tamper,
        )
        try:
            shell.run()
        finally:
            shell.close()
    return 0


COMMANDS = {
    "keygen": cmd_keygen,
    "rotate": cmd_rotate,
    "server": cmd_server,
    "client": cmd_client,
}


def main(argv: list[str] | None = None) -> int:
    """Parse arguments and dispatch to the subcommand handler."""
    args = build_parser().parse_args(argv)
    return COMMANDS[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
