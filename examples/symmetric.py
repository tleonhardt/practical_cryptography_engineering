"""One-shot authenticated encryption for small files."""

import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from output_files import write_outputs

CIPHERS = {"aes256gcm": AESGCM, "chacha20poly1305": ChaCha20Poly1305}
NONCE_SIZE = 12
TAG_SIZE = 16


def symkey(key: Path) -> None:
    write_outputs((key, os.urandom(32)))


def load_cipher(algorithm: str, key: Path):
    raw_key = key.read_bytes()
    if len(raw_key) != 32:
        raise ValueError("expected a 32-byte symmetric key")
    return CIPHERS[algorithm](raw_key)


def encrypt(algorithm: str, key: Path, input: Path, output: Path, aad: str) -> None:
    cipher = load_cipher(algorithm, key)
    nonce = os.urandom(NONCE_SIZE)
    ciphertext_and_tag = cipher.encrypt(nonce, input.read_bytes(), aad.encode("utf-8"))
    write_outputs((output, nonce + ciphertext_and_tag))


def decrypt(algorithm: str, key: Path, input: Path, output: Path, aad: str) -> None:
    cipher = load_cipher(algorithm, key)
    envelope = input.read_bytes()
    if len(envelope) < NONCE_SIZE + TAG_SIZE:
        raise ValueError("ciphertext is too short to contain a nonce and tag")
    nonce, ciphertext_and_tag = envelope[:NONCE_SIZE], envelope[NONCE_SIZE:]
    plaintext = cipher.decrypt(nonce, ciphertext_and_tag, aad.encode("utf-8"))
    write_outputs((output, plaintext))
