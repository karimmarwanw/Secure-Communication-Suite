"""Password-protected key storage, rotation and TOFU pinning (Youssef, PLAN.md section 4.5)."""

from __future__ import annotations

import hmac
import json
import os
import re
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from Crypto.PublicKey import RSA
from Crypto.PublicKey.RSA import RsaKey

from scs.crypto.asymmetric import (
    generate_rsa_keypair,
    public_key_from_pem,
    public_key_to_pem,
)
from scs.errors import KeyStoreError

# No dots or slashes, so a name can never point outside the key folder.
_NAME_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,64}")

# scrypt turns the password into a key slowly, so guessing passwords is expensive.
# These are the OWASP values, set here because older pycryptodome defaults are 8x weaker.
SCRYPT_PARAMS = {"iteration_count": 2**17, "block_size": 8, "parallelization": 1}


def _write_atomic(path: Path, data: bytes) -> None:
    """Write to a temp file in the same folder, then rename it over the target,
    so a crash never leaves a half-written key. mkstemp makes the file owner-only."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


class KeyStore:
    """Stores keys under base_dir (default data/keys).
    Private keys: PKCS#8 PEM, passphrase-protected ('scryptAndAES256-CBC').
    Public keys: plain PEM. File names: <name>.pem and <name>.pub.pem."""

    def __init__(self, base_dir: str = "data/keys") -> None:
        """Remember base_dir; create it on first save."""
        self._dir = Path(base_dir)

    def save_keypair(self, name: str, private_key: RsaKey, password: str) -> None:
        """Write <name>.pem (encrypted) and <name>.pub.pem, replacing existing files.
        To change a key, use rotate_keypair: it keeps the old one."""
        private_path, public_path = self._private_path(name), self._public_path(name)
        if not private_key.has_private():
            raise KeyStoreError("cannot save a key pair without its private key")
        if not password:
            raise KeyStoreError("the password for a private key must not be empty")
        # UTF-8 bytes, because pycryptodome only accepts Latin-1 characters in a str.
        private_pem = private_key.export_key(
            "PEM",
            passphrase=password.encode("utf-8"),
            pkcs=8,
            protection="scryptAndAES256-CBC",
            prot_params=SCRYPT_PARAMS,
        )
        _write_atomic(private_path, private_pem)
        _write_atomic(public_path, public_key_to_pem(private_key))

    def load_private_key(self, name: str, password: str) -> RsaKey:
        """Load and decrypt a private key. KeyStoreError on wrong password or missing file."""
        pem = self._read(self._private_path(name), name)
        try:
            key = RSA.import_key(pem, passphrase=password.encode("utf-8"))
        except (ValueError, IndexError, TypeError) as exc:
            raise KeyStoreError(f"wrong password or damaged file for key {name!r}") from exc
        if not key.has_private():
            raise KeyStoreError(f"the file for key {name!r} does not hold a private key")
        return key

    def load_public_key(self, name: str) -> RsaKey:
        """Load a public key. KeyStoreError if missing or corrupt."""
        return public_key_from_pem(self._read(self._public_path(name), name))

    def exists(self, name: str) -> bool:
        """True if a key pair with this name is stored."""
        # Only the private file counts: the public one can be rebuilt from it.
        return self._private_path(name).is_file()

    def get_or_create(self, name: str, password: str, bits: int = 2048) -> RsaKey:
        """Load the private key, or generate and save a new pair if none exists."""
        if self.exists(name):
            return self.load_private_key(name, password)
        key = generate_rsa_keypair(bits)
        self.save_keypair(name, key, password)
        return key

    def rotate_keypair(self, name: str, password: str, bits: int = 2048) -> RsaKey:
        """Generate a new key pair, move old files to archive/<name>.<UTC timestamp>.pem,
        save the new pair, and return the new private key.
        A wrong password raises KeyStoreError and changes nothing."""
        old_key = self.load_private_key(name, password)
        new_key = generate_rsa_keypair(bits)
        # Copy first, then overwrite: if this is interrupted, a usable key always remains.
        version = f"{name}.{datetime.now(UTC):%Y%m%dT%H%M%S_%fZ}"
        _write_atomic(self._archive / f"{version}.pem", self._private_path(name).read_bytes())
        _write_atomic(self._archive / f"{version}.pub.pem", public_key_to_pem(old_key))
        self.save_keypair(name, new_key, password)
        return new_key

    def list_versions(self, name: str) -> list[str]:
        """Archived versions, newest first, as file names inside the archive folder."""
        self._check_name(name)
        files = self._archive.glob(f"{name}.*.pem")
        return sorted((f.name for f in files if not f.name.endswith(".pub.pem")), reverse=True)

    # ------------------------------------------------------------------ internals

    @property
    def _archive(self) -> Path:
        return self._dir / "archive"

    @staticmethod
    def _check_name(name: str) -> None:
        if not _NAME_PATTERN.fullmatch(name):
            raise KeyStoreError("invalid key name: use 1-64 letters, digits, '-' or '_'")

    def _private_path(self, name: str) -> Path:
        self._check_name(name)
        return self._dir / f"{name}.pem"

    def _public_path(self, name: str) -> Path:
        self._check_name(name)
        return self._dir / f"{name}.pub.pem"

    @staticmethod
    def _read(path: Path, name: str) -> bytes:
        try:
            return path.read_bytes()
        except OSError as exc:
            raise KeyStoreError(f"key {name!r} not found or not readable") from exc


class KnownHosts:
    """Trust-on-first-use pinning of server public key fingerprints (data/known_hosts.json).

    The file is read again on every call, so two clients on one computer can share it.
    A damaged file raises KeyStoreError: treating it as empty would make every server
    look "new" and hide an attacker."""

    def __init__(self, path: str = "data/known_hosts.json") -> None:
        """Load the pinned fingerprints from path (empty if missing)."""
        self._path = Path(path)
        self._load()  # report a damaged file at startup

    def check(self, host: str, port: int, fp: str) -> str:
        """Return "new", "match" or "mismatch" for this host:port and fingerprint.
        Never saves anything: only remember() makes a server trusted."""
        known = self._load().get(self._entry(host, port))
        if known is None:
            return "new"
        return "match" if hmac.compare_digest(known.encode(), fp.encode()) else "mismatch"

    def remember(self, host: str, port: int, fp: str) -> None:
        """Pin fp for host:port and save the file. Replaces an older fingerprint, so call it
        only after the user has confirmed the new one."""
        hosts = self._load()
        hosts[self._entry(host, port)] = fp
        _write_atomic(self._path, json.dumps(hosts, indent=2, sort_keys=True).encode("utf-8"))

    # ------------------------------------------------------------------ internals

    @staticmethod
    def _entry(host: str, port: int) -> str:
        return f"{host.lower()}:{port}"

    def _load(self) -> dict[str, str]:
        try:
            hosts = json.loads(self._path.read_bytes())
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            raise KeyStoreError(f"cannot read {self._path}: the file is damaged") from exc
        if not isinstance(hosts, dict) or not all(isinstance(fp, str) for fp in hosts.values()):
            raise KeyStoreError(f"cannot read {self._path}: the file is damaged")
        return hosts
