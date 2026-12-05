# Original examples

The original project paired mbed TLS with PyCA cryptography and paired
libsodium with PyNaCl. Its historical source, build instructions and slides
are available at the revision immediately preceding the modernization.
The current C examples link against an installed OpenSSL. Updates to that
C library come from your platform's package manager.

| Earlier lesson | Current walkthrough |
| --- | --- |
| AES-GCM file encryption and NaCl SecretBox | [AES-256-GCM and ChaCha20-Poly1305](encryption.md) |
| ECDH and key derivation | [X25519, HKDF and ML-KEM](key-establishment.md) |
| Password-based key derivation | [Argon2id](passwords.md) |
| RSA and NaCl signing | [Ed25519 and ML-DSA](signatures.md) |

The AES-GCM file layout is retained. To read an older AES-256-GCM file,
supply its original 32 key bytes in a binary key file and the original UTF-8
associated data. The earlier `hex:` prefix and hexadecimal characters were
command-line notation. A SecretBox ciphertext or RSA signature uses a
different algorithm and needs the appropriate original reader or verifier.

[Browse the original source](https://github.com/tleonhardt/practical_cryptography_engineering/tree/736c515d13682353c67de5f0ce92c630869af612)
or [read the original presentation](https://github.com/tleonhardt/practical_cryptography_engineering/blob/736c515d13682353c67de5f0ce92c630869af612/Practical_Cryptography_Engineering.pdf).
