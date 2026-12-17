"""Multi-client chat server (Adam, PLAN.md section 4.7)."""

from __future__ import annotations

import logging
import queue
import socket
import threading
import time

from scs.auth.handlers import AuthHandlers
from scs.auth.sessions import SessionManager
from scs.auth.userstore import UserStore
from scs.crypto.hashing import sha256_hex, verify_sha256
from scs.errors import AuthenticationError, IntegrityError, ProtocolError, SCSError
from scs.keymgmt.keystore import KeyStore
from scs.net.framing import disconnect, finish_and_drain
from scs.net.protocol import (
    AUTH_FAIL,
    BROADCAST,
    CERT_LOGIN,
    CERT_LOGIN_START,
    CHAT,
    ERROR,
    LOGIN,
    LOGOUT,
    REGISTER,
    USERS,
    server_handshake,
)
from scs.net.secure_channel import SecureChannel

SERVER_KEY_NAME = "server"
HANDSHAKE_TIMEOUT_SECONDS = 10
ACCEPT_POLL_SECONDS = 0.2  # how quickly serve_forever notices shutdown()
MAX_CONNECTIONS = 100
MAX_REASON_CHARS = 200
MAX_TEXT_CHARS = 10_000
MAX_WAITING_MESSAGES = 100  # a client that falls further behind is disconnected

LOGIN_TYPES = (REGISTER, LOGIN, CERT_LOGIN_START, CERT_LOGIN)  # handled by Karim's AuthHandlers
NEEDS_LOGIN = (CHAT, USERS, LOGOUT)

log = logging.getLogger(__name__)


class _Client:
    """One connected client. Messages from other users go through a queue and are sent by
    their own thread, so a slow client never blocks the user who is writing to it."""

    def __init__(self, channel: SecureChannel) -> None:
        self.channel = channel
        self.username: str | None = None  # set while the user is online
        self.token: str | None = None  # the login behind username
        self.replaced = False  # the same user connected again somewhere else
        self._waiting: queue.Queue[dict | None] = queue.Queue(MAX_WAITING_MESSAGES)
        threading.Thread(target=self._deliver_waiting, daemon=True).start()

    def deliver(self, msg: dict) -> bool:
        """Queue msg without waiting for this client. False if too many are waiting."""
        try:
            self._waiting.put_nowait(msg)
        except queue.Full:
            return False
        return True

    def refuse(self, reason: str) -> None:
        """Send an ERROR. The reason may quote what the client sent, so it is cut short."""
        self.channel.send({"type": ERROR, "reason": reason[:MAX_REASON_CHARS]})

    def close(self) -> None:
        """Close the connection and stop the sending thread."""
        self.channel.close()
        try:
            self._waiting.put_nowait(None)
        except queue.Full:
            pass  # the thread is busy sending and stops because the socket is closed

    def _deliver_waiting(self) -> None:
        try:
            while (msg := self._waiting.get()) is not None:
                self.channel.send(msg)
        except (SCSError, OSError):
            disconnect(self.channel.sock)


class ChatServer:
    """TCP chat server; one thread per client.

    ``host`` and ``port`` are the address it listens on; with port 0 the system picks a free
    port and ``port`` holds the real one."""

    # shortcut: one peer can use up all MAX_CONNECTIONS, limit them per address before
    # running this on a public network

    def __init__(
        self,
        host: str,
        port: int,
        keystore: KeyStore,
        users: UserStore,
        sessions: SessionManager,
        key_password: str,
    ) -> None:
        """Store dependencies, load the server key (created on first run) and open the port."""
        self.users = users
        self.sessions = sessions
        self.auth = AuthHandlers(users, sessions)
        self._key = keystore.get_or_create(SERVER_KEY_NAME, key_password)
        self._listener = socket.create_server((host, port))
        self._listener.settimeout(ACCEPT_POLL_SECONDS)
        self.host, self.port = self._listener.getsockname()[:2]
        self._connections: set[socket.socket] = set()
        self._online: dict[str, _Client] = {}  # username -> connection
        self._lock = threading.Lock()  # guards _connections and _online
        self._stopping = threading.Event()

    def serve_forever(self) -> None:
        """Accept clients until shutdown(), one thread per client."""
        while not self._stopping.is_set():
            try:
                sock, address = self._listener.accept()
            except TimeoutError:
                continue
            except OSError as exc:
                if not self._stopping.is_set():
                    log.error("cannot accept a client: %s", exc)
                    time.sleep(ACCEPT_POLL_SECONDS)  # e.g. too many open files: let some close
                continue
            with self._lock:
                refused = len(self._connections) >= MAX_CONNECTIONS or self._stopping.is_set()
                if not refused:
                    self._connections.add(sock)
            if refused:
                log.warning("%s: connection refused, the server is full or stopping", address)
                sock.close()
                continue
            threading.Thread(target=self._serve_client, args=(sock, address), daemon=True).start()

    def shutdown(self) -> None:
        """Stop accepting and close all client connections."""
        self._stopping.set()
        disconnect(self._listener)  # on Linux, close() alone waits for the running accept()
        self._listener.close()
        with self._lock:
            for sock in self._connections:
                disconnect(sock)

    def _serve_client(self, sock: socket.socket, address: tuple) -> None:
        """Serve one client until it leaves. Whatever goes wrong ends only this connection."""
        try:
            sock.settimeout(HANDSHAKE_TIMEOUT_SECONDS)
            channel = server_handshake(sock, self._key)
            sock.settimeout(None)  # a user may stay quiet for as long as they like
            self._receive_loop(_Client(channel))
        except IntegrityError:
            log.warning("%s: tampered frame, connection closed", address)
        except (SCSError, OSError) as exc:
            log.info("%s: connection closed: %.200s", address, exc)
        except Exception:
            log.exception("%s: unexpected error, connection closed", address)
        finally:
            with self._lock:
                self._connections.discard(sock)
            sock.close()

    def _receive_loop(self, client: _Client) -> None:
        refused = False
        try:
            while True:
                try:
                    self._handle(client, client.channel.recv())
                except AuthenticationError as exc:
                    client.channel.send({"type": AUTH_FAIL, "reason": str(exc)})
        except ProtocolError as exc:
            client.refuse(str(exc))
            refused = True
            raise
        finally:
            self._set_offline(client)
            if refused:  # so the ERROR is not lost when the client had sent more after it
                finish_and_drain(client.channel.sock)
            client.close()

    def _handle(self, client: _Client, msg: dict) -> None:
        kind = msg.get("type")
        if kind in LOGIN_TYPES:
            reply = self.auth.handle(msg)
            client.channel.send(reply)
            if "token" in reply:  # logged in: from now on the user gets messages
                self._set_online(client, reply["username"], reply["token"])
            return
        if kind not in NEEDS_LOGIN:
            raise ProtocolError("unknown message type")
        token = msg.get("token")
        username = self.sessions.validate(token)
        if kind == LOGOUT:
            self.sessions.revoke(token)
            self._set_offline(client)
            return
        self._set_online(client, username, token)
        if kind == CHAT:
            self._forward_chat(client, username, msg)
        else:
            client.channel.send({"type": USERS, "users": sorted(self._online_now())})

    def _forward_chat(self, client: _Client, sender: str, msg: dict) -> None:
        """Check a CHAT message and pass it on to one user, or to all others if to is None."""
        text, to = msg.get("text"), msg.get("to")
        if not isinstance(text, str) or not isinstance(to, str | None):
            raise ProtocolError("malformed CHAT message")
        try:
            data = text.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ProtocolError("malformed CHAT message") from exc
        if len(text) > MAX_TEXT_CHARS:
            client.refuse(f"messages can have at most {MAX_TEXT_CHARS} characters")
            return
        if not verify_sha256(data, msg.get("sha256")):
            raise IntegrityError("the digest does not match the text")

        online = self._online_now()
        if to is None:
            receivers = [c for name, c in online.items() if name != sender]
        else:
            receivers = [online[to]] if to in online else []
        if to is not None and not receivers:
            client.refuse(f"{to} is not online")
        for receiver in receivers:
            delivered = receiver.deliver(
                {
                    "type": BROADCAST,
                    "from": sender,
                    "to": to,
                    "text": text,
                    "sha256": sha256_hex(data),  # not the sender's copy: it can be padded
                    "ts": time.time(),
                }
            )
            if not delivered:
                log.warning("%s is too slow, connection closed", receiver.username)
                # Now, not later: on Windows, closing does not wake its receive thread.
                # shortcut: on Windows that thread and its connection slot stay in use until
                # the client closes; end idle connections with a read timeout if that matters.
                self._set_offline(receiver)
                disconnect(receiver.channel.sock)

    def _online_now(self) -> dict[str, _Client]:
        """Everyone online. Users whose login expired or was revoked are removed first."""
        with self._lock:
            for name, client in list(self._online.items()):
                try:
                    self.sessions.validate(client.token)
                except AuthenticationError:
                    del self._online[name]
                    client.username = None
            return dict(self._online)

    def _set_online(self, client: _Client, username: str, token: str) -> None:
        """Connect username to this client. An older connection of the same user is closed."""
        with self._lock:
            if client.replaced:
                raise ConnectionError("replaced by a newer login")
            client.token = token
            if client.username == username:
                return
            if client.username is not None:  # the same connection changed user
                del self._online[client.username]
            old = self._online.get(username)
            if old is not None:
                old.replaced = True
                old.username = None
                disconnect(old.channel.sock)
            client.username = username
            self._online[username] = client

    def _set_offline(self, client: _Client) -> None:
        with self._lock:
            if client.username is not None:
                del self._online[client.username]
                client.username = None
