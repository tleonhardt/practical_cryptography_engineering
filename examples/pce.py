"""Run the Python practical cryptography examples."""

import argparse
import sys
from pathlib import Path

import public_key
import symmetric
from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    def add(handler, description, paths, algorithms=(), *, aad=False):
        command = commands.add_parser(handler.__name__, help=description, description=description)
        if algorithms:
            command.add_argument("algorithm", choices=algorithms)
        for name in paths.split():
            command.add_argument(name, type=Path, metavar=name.upper())
        if aad:
            command.add_argument("aad", metavar="AAD", help="associated data as UTF-8 text")
        command.set_defaults(handler=handler)

    signatures = ("ed25519", "mldsa65")
    add(public_key.keygen, "Generate a PEM key pair", "private public", public_key.KEY_TYPES)
    add(public_key.sign, "Create a detached signature", "private message signature", signatures)
    add(public_key.verify, "Verify a detached signature", "public message signature", signatures)
    add(public_key.derive, "Derive a shared key", "private peer_public output", ("x25519",))
    add(
        public_key.encapsulate,
        "Encapsulate a shared secret",
        "public ciphertext secret",
        ("mlkem768",),
    )
    add(
        public_key.decapsulate,
        "Recover a shared secret",
        "private ciphertext secret",
        ("mlkem768",),
    )
    add(symmetric.symkey, "Generate a 32-byte symmetric key", "key")
    add(
        symmetric.encrypt,
        "Encrypt and authenticate a file",
        "key input output",
        symmetric.CIPHERS,
        aad=True,
    )
    add(
        symmetric.decrypt,
        "Authenticate and decrypt a file",
        "key input output",
        symmetric.CIPHERS,
        aad=True,
    )
    return parser.parse_args()


def main() -> int:
    arguments = vars(parse_args())
    handler = arguments.pop("handler")
    command = arguments.pop("command")
    try:
        handler(**arguments)
    except InvalidSignature:
        print("Signature verification failed", file=sys.stderr)
        return 1
    except InvalidTag:
        print("Ciphertext authentication failed", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, OverflowError, UnsupportedAlgorithm) as error:
        print(f"{command}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
