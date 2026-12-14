"""Tests for scs/keymgmt/keystore.py (Youssef)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from Crypto.IO import PEM
from Crypto.PublicKey import RSA
from Crypto.PublicKey.RSA import RsaKey
from Crypto.Util.asn1 import DerSequence

from scs.crypto.asymmetric import fingerprint
from scs.errors import KeyStoreError
from scs.keymgmt import keystore
from scs.keymgmt.keystore import KeyStore, KnownHosts

PASSWORD = "Correct-Horse-1"
FP_A = ":".join(["AA"] * 16)
FP_B = ":".join(["BB"] * 16)
REAL_SCRYPT_PARAMS = keystore.SCRYPT_PARAMS


@pytest.fixture(autouse=True)
def fast_scrypt(monkeypatch: pytest.MonkeyPatch) -> None:
    """scrypt is slow on purpose; a weaker setting keeps these tests fast."""
    monkeypatch.setattr(keystore, "SCRYPT_PARAMS", {**REAL_SCRYPT_PARAMS, "iteration_count": 2**14})


@pytest.fixture
def keys_dir(tmp_path: Path) -> Path:
    return tmp_path / "keys"


@pytest.fixture
def store(keys_dir: Path) -> KeyStore:
    return KeyStore(str(keys_dir))


def _files(folder: Path) -> list[str]:
    return sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file())


# ---------------------------------------------------------------- Y3: save and load


def test_save_and_load(store: KeyStore, keys_dir: Path, rsa_key: RsaKey) -> None:
    store.save_keypair("server", rsa_key, PASSWORD)
    assert _files(keys_dir) == ["server.pem", "server.pub.pem"]
    assert store.load_private_key("server", PASSWORD) == rsa_key
    assert store.load_public_key("server") == rsa_key.publickey()


def test_keystore_encrypted_on_disk(store: KeyStore, keys_dir: Path, rsa_key: RsaKey) -> None:
    store.save_keypair("server", rsa_key, PASSWORD)
    private_file = (keys_dir / "server.pem").read_bytes()
    assert b"ENCRYPTED PRIVATE KEY" in private_file
    with pytest.raises(ValueError):
        RSA.import_key(private_file)  # unreadable without the password
    public_file = (keys_dir / "server.pub.pem").read_bytes()
    assert b"PUBLIC KEY" in public_file and b"PRIVATE" not in public_file


def test_keystore_wrong_password(store: KeyStore, rsa_key: RsaKey) -> None:
    store.save_keypair("server", rsa_key, PASSWORD)
    for wrong in ("wrong", "", PASSWORD.lower()):
        with pytest.raises(KeyStoreError):
            store.load_private_key("server", wrong)


def test_scrypt_strength(
    store: KeyStore, keys_dir: Path, rsa_key: RsaKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """OWASP recommends N=2^17, r=8, p=1. Read the values back from the saved file."""
    monkeypatch.setattr(keystore, "SCRYPT_PARAMS", REAL_SCRYPT_PARAMS)
    store.save_keypair("server", rsa_key, PASSWORD)
    der, _, _ = PEM.decode((keys_dir / "server.pem").read_text())
    algorithm = DerSequence().decode(DerSequence().decode(der)[0])
    kdf = DerSequence().decode(DerSequence().decode(algorithm[1])[0])
    _salt, n, r, p = DerSequence().decode(kdf[1])[:4]
    assert (n, r, p) == (2**17, 8, 1)


def test_non_english_password(store: KeyStore, rsa_key: RsaKey) -> None:
    store.save_keypair("server", rsa_key, "كلمة سر قوية")
    assert store.load_private_key("server", "كلمة سر قوية") == rsa_key
    with pytest.raises(KeyStoreError):
        store.load_private_key("server", "كلمة")


def test_keys_survive_restart(store: KeyStore, keys_dir: Path, rsa_key: RsaKey) -> None:
    store.save_keypair("server", rsa_key, PASSWORD)
    assert KeyStore(str(keys_dir)).load_private_key("server", PASSWORD) == rsa_key


def test_missing_key(store: KeyStore) -> None:
    with pytest.raises(KeyStoreError, match="nobody"):
        store.load_private_key("nobody", PASSWORD)
    with pytest.raises(KeyStoreError, match="nobody"):
        store.load_public_key("nobody")


def test_corrupt_files(store: KeyStore, keys_dir: Path, rsa_key: RsaKey) -> None:
    store.save_keypair("server", rsa_key, PASSWORD)
    for name in ("server.pem", "server.pub.pem"):
        path = keys_dir / name
        path.write_bytes(path.read_bytes()[:100])
    with pytest.raises(KeyStoreError):
        store.load_private_key("server", PASSWORD)
    with pytest.raises(KeyStoreError):
        store.load_public_key("server")


def test_public_key_in_private_file_is_refused(
    store: KeyStore, keys_dir: Path, rsa_key: RsaKey
) -> None:
    store.save_keypair("server", rsa_key, PASSWORD)
    (keys_dir / "server.pem").write_bytes((keys_dir / "server.pub.pem").read_bytes())
    with pytest.raises(KeyStoreError):
        store.load_private_key("server", PASSWORD)


def test_save_refuses_public_key(store: KeyStore, keys_dir: Path, rsa_key: RsaKey) -> None:
    with pytest.raises(KeyStoreError):
        store.save_keypair("server", rsa_key.publickey(), PASSWORD)
    assert not keys_dir.exists()


def test_empty_password_refused(store: KeyStore, keys_dir: Path, rsa_key: RsaKey) -> None:
    with pytest.raises(KeyStoreError, match="password"):
        store.save_keypair("server", rsa_key, "")
    assert not keys_dir.exists()


@pytest.mark.parametrize(
    "name", ["", "../evil", "a/b", "a\\b", "C:evil", "server.pub", "..", "a b", "x" * 65, "ok\n"]
)
def test_unsafe_names_refused(store: KeyStore, tmp_path: Path, rsa_key: RsaKey, name: str) -> None:
    """A name must not be able to point outside the key folder."""
    for action in (
        lambda: store.save_keypair(name, rsa_key, PASSWORD),
        lambda: store.load_private_key(name, PASSWORD),
        lambda: store.load_public_key(name),
        lambda: store.exists(name),
        lambda: store.get_or_create(name, PASSWORD),
        lambda: store.rotate_keypair(name, PASSWORD),
        lambda: store.list_versions(name),
    ):
        with pytest.raises(KeyStoreError, match="name"):
            action()
    assert _files(tmp_path) == []


# ---------------------------------------------------------------- Y3: exists, get_or_create


def test_exists(store: KeyStore, rsa_key: RsaKey) -> None:
    assert store.exists("server") is False
    store.save_keypair("server", rsa_key, PASSWORD)
    assert store.exists("server") is True
    assert store.exists("other") is False


def test_get_or_create(store: KeyStore) -> None:
    created = store.get_or_create("server", PASSWORD)
    assert created.has_private()
    assert store.get_or_create("server", PASSWORD) == created


def test_get_or_create_wrong_password_keeps_key(store: KeyStore, rsa_key: RsaKey) -> None:
    """A typo in the password must not silently replace the server's key."""
    store.save_keypair("server", rsa_key, PASSWORD)
    with pytest.raises(KeyStoreError):
        store.get_or_create("server", "typo")
    assert store.load_private_key("server", PASSWORD) == rsa_key


def test_get_or_create_keeps_private_key_if_public_file_is_lost(
    store: KeyStore, keys_dir: Path, rsa_key: RsaKey
) -> None:
    store.save_keypair("server", rsa_key, PASSWORD)
    (keys_dir / "server.pub.pem").unlink()
    assert store.get_or_create("server", PASSWORD) == rsa_key


# ---------------------------------------------------------------- Y3: rotation


def test_rotate_archives_old_key(store: KeyStore, keys_dir: Path, rsa_key: RsaKey) -> None:
    store.save_keypair("server", rsa_key, PASSWORD)
    new_key = store.rotate_keypair("server", PASSWORD)

    assert new_key != rsa_key
    assert store.load_private_key("server", PASSWORD) == new_key
    assert store.load_public_key("server") == new_key.publickey()

    (version,) = store.list_versions("server")
    archived = (keys_dir / "archive" / version).read_bytes()
    assert b"ENCRYPTED PRIVATE KEY" in archived
    assert RSA.import_key(archived, passphrase=PASSWORD) == rsa_key


def test_rotate_twice_lists_newest_first(store: KeyStore, keys_dir: Path, rsa_key: RsaKey) -> None:
    store.save_keypair("server", rsa_key, PASSWORD)
    second = store.rotate_keypair("server", PASSWORD)
    store.rotate_keypair("server", PASSWORD)

    versions = store.list_versions("server")
    archived = [
        RSA.import_key((keys_dir / "archive" / v).read_bytes(), passphrase=PASSWORD)
        for v in versions
    ]
    assert archived == [second, rsa_key]


def test_rotate_wrong_password_changes_nothing(
    store: KeyStore, keys_dir: Path, rsa_key: RsaKey
) -> None:
    store.save_keypair("server", rsa_key, PASSWORD)
    before = {f: (keys_dir / f).read_bytes() for f in _files(keys_dir)}
    with pytest.raises(KeyStoreError):
        store.rotate_keypair("server", "wrong")
    assert {f: (keys_dir / f).read_bytes() for f in _files(keys_dir)} == before


def test_failed_write_keeps_old_key(
    store: KeyStore, keys_dir: Path, rsa_key: RsaKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A crash or full disk during rotation must not lose the key or leave temp files."""
    store.save_keypair("server", rsa_key, PASSWORD)

    def disk_full(src: object, dst: object) -> None:
        raise OSError("No space left on device")

    with monkeypatch.context() as m:
        m.setattr("scs.keymgmt.keystore.os.replace", disk_full)
        with pytest.raises(OSError, match="No space"):
            store.rotate_keypair("server", PASSWORD)
    assert store.load_private_key("server", PASSWORD) == rsa_key
    assert _files(keys_dir) == ["server.pem", "server.pub.pem"]


def test_rotate_weak_size_changes_nothing(store: KeyStore, rsa_key: RsaKey) -> None:
    store.save_keypair("server", rsa_key, PASSWORD)
    with pytest.raises(ValueError):
        store.rotate_keypair("server", PASSWORD, bits=1024)
    assert store.load_private_key("server", PASSWORD) == rsa_key
    assert store.list_versions("server") == []


def test_rotate_missing_key(store: KeyStore) -> None:
    with pytest.raises(KeyStoreError, match="nobody"):
        store.rotate_keypair("nobody", PASSWORD)


def test_list_versions_is_per_name(store: KeyStore, rsa_key: RsaKey) -> None:
    assert store.list_versions("server") == []
    for name in ("server", "server-2"):
        store.save_keypair(name, rsa_key, PASSWORD)
    store.rotate_keypair("server-2", PASSWORD)
    assert store.list_versions("server") == []
    assert len(store.list_versions("server-2")) == 1


# ---------------------------------------------------------------- Y4: known hosts


@pytest.fixture
def hosts_file(tmp_path: Path) -> Path:
    return tmp_path / "data" / "known_hosts.json"


def test_known_hosts_states(hosts_file: Path) -> None:
    hosts = KnownHosts(str(hosts_file))
    assert hosts.check("127.0.0.1", 5050, FP_A) == "new"
    hosts.remember("127.0.0.1", 5050, FP_A)
    assert hosts.check("127.0.0.1", 5050, FP_A) == "match"
    assert hosts.check("127.0.0.1", 5050, FP_B) == "mismatch"


def test_known_hosts_with_real_keys(
    hosts_file: Path, rsa_key: RsaKey, other_rsa_key: RsaKey
) -> None:
    """The real use: the same server key matches, an attacker's key does not."""
    hosts = KnownHosts(str(hosts_file))
    hosts.remember("chat.example", 5050, fingerprint(rsa_key))
    assert hosts.check("chat.example", 5050, fingerprint(rsa_key.publickey())) == "match"
    assert hosts.check("chat.example", 5050, fingerprint(other_rsa_key)) == "mismatch"


def test_known_hosts_check_never_saves(hosts_file: Path) -> None:
    """An attacker must not become trusted just by connecting."""
    hosts = KnownHosts(str(hosts_file))
    assert hosts.check("127.0.0.1", 5050, FP_A) == "new"
    assert hosts.check("127.0.0.1", 5050, FP_A) == "new"
    assert not hosts_file.exists()

    hosts.remember("127.0.0.1", 5050, FP_A)
    assert hosts.check("127.0.0.1", 5050, FP_B) == "mismatch"
    assert hosts.check("127.0.0.1", 5050, FP_A) == "match"


def test_known_hosts_survive_restart(hosts_file: Path) -> None:
    KnownHosts(str(hosts_file)).remember("127.0.0.1", 5050, FP_A)
    reopened = KnownHosts(str(hosts_file))
    assert reopened.check("127.0.0.1", 5050, FP_A) == "match"
    assert reopened.check("127.0.0.1", 5050, FP_B) == "mismatch"


def test_known_hosts_separate_per_host_and_port(hosts_file: Path) -> None:
    hosts = KnownHosts(str(hosts_file))
    hosts.remember("127.0.0.1", 5050, FP_A)
    assert hosts.check("127.0.0.1", 6060, FP_A) == "new"
    assert hosts.check("10.0.0.5", 5050, FP_A) == "new"


def test_known_hosts_ignores_host_letter_case(hosts_file: Path) -> None:
    """Host names are not case-sensitive, so "LOCALHOST" must not look like a new server."""
    hosts = KnownHosts(str(hosts_file))
    hosts.remember("localhost", 5050, FP_A)
    assert hosts.check("LOCALHOST", 5050, FP_B) == "mismatch"


def test_known_hosts_remember_accepts_rotated_key(hosts_file: Path) -> None:
    hosts = KnownHosts(str(hosts_file))
    hosts.remember("127.0.0.1", 5050, FP_A)
    hosts.remember("127.0.0.1", 5050, FP_B)
    assert hosts.check("127.0.0.1", 5050, FP_B) == "match"
    assert hosts.check("127.0.0.1", 5050, FP_A) == "mismatch"


def test_known_hosts_two_clients_share_the_file(hosts_file: Path) -> None:
    """Two clients open on one laptop must not erase each other's entries."""
    first, second = KnownHosts(str(hosts_file)), KnownHosts(str(hosts_file))
    first.remember("server-a", 5050, FP_A)
    second.remember("server-b", 5050, FP_B)
    assert first.check("server-b", 5050, FP_B) == "match"
    assert second.check("server-a", 5050, FP_A) == "match"


@pytest.mark.parametrize(
    "content",
    [b"", b"{broken", b"[]", b'{"127.0.0.1:5050": 7}', b"\xff\xfe"],
    ids=["empty", "bad-json", "not-a-dict", "not-text", "binary"],
)
def test_known_hosts_damaged_file_is_an_error(hosts_file: Path, content: bytes) -> None:
    """Treating a damaged file as empty would make every server look "new" again."""
    hosts_file.parent.mkdir(parents=True)
    hosts_file.write_bytes(content)
    with pytest.raises(KeyStoreError, match="known_hosts.json"):
        KnownHosts(str(hosts_file))
    assert hosts_file.read_bytes() == content


def test_known_hosts_damaged_while_running(hosts_file: Path) -> None:
    hosts = KnownHosts(str(hosts_file))
    hosts.remember("127.0.0.1", 5050, FP_A)
    hosts_file.write_bytes(b"{broken")
    with pytest.raises(KeyStoreError):
        hosts.check("127.0.0.1", 5050, FP_B)
    with pytest.raises(KeyStoreError):
        hosts.remember("127.0.0.1", 5050, FP_B)


def test_known_hosts_file_is_readable_json(hosts_file: Path) -> None:
    KnownHosts(str(hosts_file)).remember("127.0.0.1", 5050, FP_A)
    assert json.loads(hosts_file.read_text()) == {"127.0.0.1:5050": FP_A}
