"""Performance numbers for the report: AES-GCM MB/s, RSA keygen/sign/verify, PBKDF2 (Mohammed)."""

import time

from Crypto.Random import get_random_bytes

from scs.auth.passwords import hash_password
from scs.crypto.asymmetric import (
    generate_rsa_keypair,
    rsa_decrypt,
    rsa_encrypt,
    sign,
    verify_signature,
)
from scs.crypto.symmetric import encrypt, generate_key

REPEAT = 10  # each measurement is the average of this many runs


def _seconds(func, *args) -> float:
    """How long func(*args) takes on average, in seconds."""
    start = time.perf_counter()
    for _ in range(REPEAT):
        func(*args)
    return (time.perf_counter() - start) / REPEAT


def main() -> None:
    """Run all benchmarks and print a results table."""
    print(f"{'Benchmark':<36} {'Result':>14}")
    print("-" * 51)

    key = generate_key()
    for label, size in (("1 KB", 1024), ("1 MB", 1024 * 1024), ("10 MB", 10 * 1024 * 1024)):
        data = get_random_bytes(size)
        seconds = _seconds(encrypt, key, data)
        print(f"{'AES-GCM encrypt ' + label:<36} {size / (1024 * 1024) / seconds:>9.2f} MB/s")

    message = b"benchmark message"
    for bits in (2048, 3072):
        start = time.perf_counter()
        private_key = generate_rsa_keypair(bits)
        keygen = time.perf_counter() - start
        public_key = private_key.publickey()
        signature = sign(private_key, message)
        ciphertext = rsa_encrypt(public_key, message)
        results = (
            ("keygen", keygen),
            ("sign", _seconds(sign, private_key, message)),
            ("verify", _seconds(verify_signature, public_key, message, signature)),
            ("OAEP encrypt", _seconds(rsa_encrypt, public_key, message)),
            ("OAEP decrypt", _seconds(rsa_decrypt, private_key, ciphertext)),
        )
        for name, seconds in results:
            print(f"{f'RSA-{bits} {name}':<36} {seconds * 1000:>11.2f} ms")

    for iterations in (100_000, 300_000, 600_000):
        seconds = _seconds(hash_password, "benchmark", iterations)
        print(f"{f'PBKDF2 {iterations:,} iterations':<36} {seconds * 1000:>11.2f} ms")


if __name__ == "__main__":
    main()
