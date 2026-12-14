"""Small helpers shared by several test files."""

import base64

# Python's JSON parser fails on these with ValueError / RecursionError, not JSONDecodeError.
HUGE_NUMBER_JSON = b'{"n":' + b"9" * 5000 + b"}"
DEEP_JSON = b'{"n":' + b"[" * 100_000 + b"]" * 100_000 + b"}"


def flip_byte(b64: str) -> str:
    """Change one bit of base64-encoded data, like an attacker on the network."""
    raw = bytearray(base64.b64decode(b64))
    raw[0] ^= 0x01
    return base64.b64encode(bytes(raw)).decode()
