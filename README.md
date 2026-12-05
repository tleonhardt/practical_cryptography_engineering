# Practical Cryptography Engineering

Encrypt a file in Python and open it in C. Sign a message in C and verify it in
Python. These examples use [PyCA cryptography](https://cryptography.io/en/stable/)
and the [OpenSSL EVP API](https://docs.openssl.org/3.5/man7/ossl-guide-libcrypto-introduction/)
to teach the same operations on the same bytes.

| Task | Examples |
| --- | --- |
| Authenticated encryption | AES-256-GCM and ChaCha20-Poly1305 |
| Key establishment | X25519 with HKDF-SHA-256 and post-quantum ML-KEM-768 |
| Digital signatures | Ed25519 and post-quantum ML-DSA-65 |
| Deriving a key from a password | Argon2id |

## Try it

Install uv, CMake 3.18 or newer, a C compiler, Make, and the OpenSSL 3.5+
development libraries. From the repository root in a POSIX shell:

```sh
make install
make test
mkdir -p lab
printf 'Hello from Python\n' > lab/message
uv run python examples/pce.py symkey lab/key
uv run python examples/pce.py encrypt aes256gcm lab/key lab/message lab/sealed 'lesson 1'
build/pce decrypt aes256gcm lab/key lab/sealed lab/opened 'lesson 1'
cmp lab/message lab/opened
```

For Windows build commands, see the [setup guide](docs/index.md).
Use a fresh lab directory for each run. Commands create new output files and
refuse to overwrite existing ones.

[Read the walkthroughs](docs/index.md) or run `make docs` to browse the
Zensical site locally. Run `make check` for the development checks and
`make docs-test` for a strict documentation build.

The [original examples and slides](docs/history.md) remain available for readers
following the earlier presentation.
