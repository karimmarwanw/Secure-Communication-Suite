"""AES-GCM channel with sequence numbers (Adam, PLAN.md section 4.7).

Same idea as IPsec ESP (lecture Ch20): every message carries a sequence number,
starting at 1, and the receiver rejects replays. Here the receiver is stricter than
ESP's window: TCP keeps order, so it needs exactly last_seq + 1.
"""

from __future__ import annotations

import json
import socket
import threading

from scs.crypto.symmetric import EncryptedBlob, decrypt, encrypt
from scs.errors import ProtocolError
from scs.net.framing import recv_frame, send_frame


class SecureChannel:
    """Wraps a socket after the handshake. Every frame:
    {"type":"ENC","seq":n,"nonce":..,"ct":..,"tag":..}
    AAD = b"SCS1|" + direction + b"|" + str(seq). Receiver requires seq == last_seq + 1
    (rejects replays, drops, and reordering with ProtocolError)."""

    def __init__(
        self, sock: socket.socket, send_key: bytes, recv_key: bytes, is_server: bool
    ) -> None:
        """Wrap sock with per-direction keys."""
        self.sock = sock
        self.send_key = send_key
        self.recv_key = recv_key
        # The direction label is inside the AAD, so a frame bounced back to its sender fails.
        self.send_dir = b"S2C" if is_server else b"C2S"
        self.recv_dir = b"C2S" if is_server else b"S2C"
        self.send_seq = 0  # number of the last frame sent
        self.recv_seq = 0  # number of the last frame accepted
        # The server broadcasts from many threads: one sender at a time keeps seq in order.
        self._send_lock = threading.Lock()

    def send(self, msg: dict) -> None:
        """JSON-encode msg and send it encrypted with symmetric.encrypt."""
        plaintext = json.dumps(msg, separators=(",", ":")).encode("utf-8")
        with self._send_lock:
            seq = self.send_seq + 1
            blob = encrypt(self.send_key, plaintext, aad=_aad(self.send_dir, seq))
            fields = blob.to_dict()
            send_frame(
                self.sock,
                {
                    "type": "ENC",
                    "seq": seq,
                    "nonce": fields["nonce"],
                    "ct": fields["ciphertext"],
                    "tag": fields["tag"],
                },
            )
            self.send_seq = seq

    def recv(self) -> dict:
        """Receive one message. IntegrityError / ProtocolError on any problem."""
        frame = recv_frame(self.sock)

        # 1. Shape of the frame.
        if frame.get("type") != "ENC":
            raise ProtocolError(f"expected an ENC frame, got {frame.get('type')!r}")
        seq = frame.get("seq")
        if type(seq) is not int:  # not isinstance: True would pass as 1
            raise ProtocolError("frame has no valid seq")

        # 2. Order: blocks replayed, reordered and dropped frames.
        if seq != self.recv_seq + 1:
            raise ProtocolError(f"bad seq: expected {self.recv_seq + 1}, got {seq}")

        # 3. Decrypt; the tag also covers seq and direction through the AAD.
        blob = EncryptedBlob.from_dict(
            {"nonce": frame.get("nonce"), "ciphertext": frame.get("ct"), "tag": frame.get("tag")}
        )
        plaintext = decrypt(self.recv_key, blob, aad=_aad(self.recv_dir, seq))

        # 4. The plaintext must be a JSON object.
        try:
            msg = json.loads(plaintext.decode("utf-8"))
        except (ValueError, RecursionError) as exc:  # huge numbers, deep nesting
            raise ProtocolError("decrypted message is not valid JSON") from exc
        if not isinstance(msg, dict):
            raise ProtocolError("decrypted message must be a JSON object")

        self.recv_seq = seq  # move forward only after every check passed
        return msg

    def close(self) -> None:
        """Close the underlying socket."""
        self.sock.close()


def _aad(direction: bytes, seq: int) -> bytes:
    return b"SCS1|" + direction + b"|" + str(seq).encode("ascii")
