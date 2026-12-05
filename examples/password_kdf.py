"""Produce a fresh salt and Argon2id verifier for a public classroom password."""

import secrets

from cryptography.hazmat.primitives.kdf.argon2 import Argon2id


def main() -> None:
    salt = secrets.token_bytes(16)
    # RFC 9106's second recommended profile uses 64 MiB across four lanes.
    kdf = Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=65536)
    verifier = kdf.derive(b"classroom password")
    print(salt.hex())
    print(verifier.hex())


if __name__ == "__main__":
    main()
