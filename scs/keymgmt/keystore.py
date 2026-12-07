"""Password-protected key storage, rotation and TOFU pinning (Youssef, PLAN.md section 4.5)."""

from __future__ import annotations

from Crypto.PublicKey.RSA import RsaKey


class KeyStore:
    """Stores keys under base_dir (default data/keys).
    Private keys: PKCS#8 PEM, passphrase-protected ('scryptAndAES256-CBC').
    Public keys: plain PEM. File names: <name>.pem and <name>.pub.pem."""

    def __init__(self, base_dir: str = "data/keys") -> None:
        """Remember base_dir; create it on first save."""
        raise NotImplementedError

    def save_keypair(self, name: str, private_key: RsaKey, password: str) -> None:
        """Write <name>.pem (encrypted) and <name>.pub.pem."""
        raise NotImplementedError

    def load_private_key(self, name: str, password: str) -> RsaKey:
        """Load and decrypt a private key. KeyStoreError on wrong password or missing file."""
        raise NotImplementedError

    def load_public_key(self, name: str) -> RsaKey:
        """Load a public key. KeyStoreError if missing or corrupt."""
        raise NotImplementedError

    def exists(self, name: str) -> bool:
        """True if a key pair with this name is stored."""
        raise NotImplementedError

    def get_or_create(self, name: str, password: str, bits: int = 2048) -> RsaKey:
        """Load the private key, or generate and save a new pair if none exists."""
        raise NotImplementedError

    def rotate_keypair(self, name: str, password: str, bits: int = 2048) -> RsaKey:
        """Generate a new key pair, move old files to archive/<name>.<UTC timestamp>.pem,
        save the new pair, and return the new private key."""
        raise NotImplementedError

    def list_versions(self, name: str) -> list[str]:
        """Archived versions, newest first."""
        raise NotImplementedError


class KnownHosts:
    """Trust-on-first-use pinning of server public key fingerprints (data/known_hosts.json)."""

    def __init__(self, path: str = "data/known_hosts.json") -> None:
        """Load the pinned fingerprints from path (empty if missing)."""
        raise NotImplementedError

    def check(self, host: str, port: int, fp: str) -> str:
        """Return "new", "match" or "mismatch" for this host:port and fingerprint."""
        raise NotImplementedError

    def remember(self, host: str, port: int, fp: str) -> None:
        """Pin fp for host:port and save the file."""
        raise NotImplementedError
