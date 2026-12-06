# Original examples

The original project paired mbed TLS with PyCA cryptography and paired libsodium with PyNaCl. The
annotated tag `original-examples` marks commit `736c515` on `master` (November 9, 2019), the last
revision before the modernization. It includes the original source, build instructions, and slides.
The current C examples link against an installed OpenSSL. Updates to that C library come from your
platform's package manager.

The [Introduction to Cryptography](introduction/index.md) adapts the presentation for this guide,
with diagrams and links to the corresponding walkthroughs.

| Earlier lesson                             | Current walkthrough                                |
| ------------------------------------------ | -------------------------------------------------- |
| AES-GCM file encryption and NaCl SecretBox | [AES-256-GCM and ChaCha20-Poly1305](encryption.md) |
| ECDH and key derivation                    | [X25519, HKDF and ML-KEM](key-establishment.md)    |
| Password-based key derivation              | [Argon2id](passwords.md)                           |
| RSA and NaCl signing                       | [Ed25519 and ML-DSA](signatures.md)                |

The AES-GCM file layout is retained. To read an older AES-256-GCM file, supply its original 32 key
bytes in a binary key file and the original UTF-8 associated data. The earlier `hex:` prefix and
hexadecimal characters were command-line notation. A SecretBox ciphertext or RSA signature uses a
different algorithm and needs the appropriate original reader or verifier.

To read the original build instructions from an existing clone:

```sh
git fetch origin tag original-examples
git show original-examples:README.md
```

[Browse the tagged source](https://github.com/tleonhardt/practical_cryptography_engineering/tree/original-examples)
or
[read the original presentation](https://github.com/tleonhardt/practical_cryptography_engineering/blob/original-examples/Practical_Cryptography_Engineering.pdf).
