"""End-to-end chat tests: real server in a thread, 2-3 real clients (Adam).

Everything goes through the real network code, login included: no shortcuts.
"""

import queue
import threading

import pytest

from scs.errors import AuthenticationError, RegistrationError
from scs.keymgmt.keystore import KnownHosts
from scs.net.client import ChatClient

PASSWORD = "Passw0rd-123"


class User:
    """A real ChatClient plus the messages its receive_loop has received."""

    def __init__(self, client):
        self.client = client
        self.inbox = queue.Queue()

    def listen(self):
        threading.Thread(target=self.client.receive_loop, args=(self.inbox.put,)).start()

    def next_message(self):
        return self.inbox.get(timeout=5)


@pytest.fixture
def new_client(running_server, tmp_path):
    """Makes connected ChatClients and closes them after the test."""
    clients = []

    def make():
        client = ChatClient(
            running_server.host,
            running_server.port,
            known_hosts=KnownHosts(str(tmp_path / "known_hosts.json")),
        )
        client.connect()
        clients.append(client)
        return client

    yield make
    for client in clients:
        client.close()


@pytest.fixture
def sign_up(new_client):
    """Register and log in a new user, then start listening."""

    def make(name):
        user = User(new_client())
        user.client.register(name, PASSWORD)
        user.client.login(name, PASSWORD)
        user.listen()
        return user

    return make


def _online(user):
    user.client.request_users()
    return user.next_message()["users"]


# ------------------------------------------------------------------ chat


def test_three_users_chat(sign_up):
    adam, karim, youssef = sign_up("adam"), sign_up("karim"), sign_up("youssef")

    adam.client.send_chat("salam ✓")
    for user in (karim, youssef):
        msg = user.next_message()
        assert (msg["from"], msg["to"], msg["text"]) == ("adam", None, "salam ✓")

    karim.client.send_chat("only for youssef", to="youssef")
    assert youssef.next_message()["text"] == "only for youssef"
    assert _online(adam) == ["adam", "karim", "youssef"]  # adam got nothing else


def test_user_who_only_listens_gets_messages(sign_up):
    """The server puts a user online at login, not at their first message."""
    adam, karim = sign_up("adam"), sign_up("karim")
    adam.client.send_chat("hi karim", to="karim")
    assert karim.next_message()["text"] == "hi karim"


def test_user_who_leaves_is_no_longer_online(sign_up):
    adam, karim = sign_up("adam"), sign_up("karim")
    karim.client.close()
    while _online(adam) != ["adam"]:
        pass  # the server needs a moment to notice; next_message stops after 5 seconds


def test_chat_keeps_working_after_a_rekey(sign_up):
    adam, karim = sign_up("adam"), sign_up("karim")
    adam.client.rekey()
    adam.client.send_chat("new keys")
    assert karim.next_message()["text"] == "new keys"


# ------------------------------------------------------------------ register and login


def test_taken_username_is_refused(sign_up, new_client):
    sign_up("adam")
    with pytest.raises(RegistrationError, match="taken"):
        new_client().register("adam", PASSWORD)


def test_weak_password_is_refused(new_client):
    with pytest.raises(RegistrationError):
        new_client().register("adam", "123")


def test_wrong_password_and_unknown_user_get_the_same_answer(sign_up, new_client):
    sign_up("adam")
    client = new_client()
    with pytest.raises(AuthenticationError) as wrong_password:
        client.login("adam", "Wrong-pass-1")
    with pytest.raises(AuthenticationError) as unknown_user:
        client.login("nobody", PASSWORD)
    assert str(wrong_password.value) == str(unknown_user.value)
    assert client.login("adam", PASSWORD)  # the same connection can still log in


def test_chat_before_login_gets_auth_fail(new_client):
    user = User(new_client())
    user.listen()
    user.client.send_chat("hi")
    assert user.next_message()["type"] == "AUTH_FAIL"


# ------------------------------------------------------------------ certificate login


def test_certificate_login(sign_up, new_client, rsa_key):
    adam = sign_up("adam")
    karim = User(new_client())
    karim.client.register("karim", PASSWORD, public_key=rsa_key.publickey())
    karim.client.login_with_certificate("karim", rsa_key)
    karim.listen()

    adam.client.send_chat("hi", to="karim")
    assert karim.next_message()["text"] == "hi"


def test_certificate_login_with_the_wrong_key_fails(new_client, rsa_key, other_rsa_key):
    client = new_client()
    client.register("karim", PASSWORD, public_key=rsa_key.publickey())
    with pytest.raises(AuthenticationError):
        client.login_with_certificate("karim", other_rsa_key)


def test_certificate_login_without_a_saved_key_fails(new_client, rsa_key):
    client = new_client()
    client.register("karim", PASSWORD)
    with pytest.raises(AuthenticationError):
        client.login_with_certificate("karim", rsa_key)
