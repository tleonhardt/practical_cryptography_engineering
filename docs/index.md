# Practical Cryptography Engineering

Each walkthrough pairs a Python program using PyCA cryptography with a C
program using OpenSSL. The examples exchange ordinary files, so you can
inspect the inputs, switch languages halfway through, and see what happens
when a message changes.

| What you want to do | Walkthrough |
| --- | --- |
| Keep a message confidential and detect changes | [Authenticated encryption](encryption.md) |
| Establish the same secret on two machines | [Key establishment](key-establishment.md) |
| Let others check who signed a message | [Digital signatures](signatures.md) |
| Derive a key from a password with a memory-hard function | [Password derivation](passwords.md) |

## Algorithm choices, December 2026

The examples pair a classical primitive with a post-quantum primitive where
quantum computers change the choice most directly. X25519 and Ed25519
illustrate widely deployed elliptic-curve operations. ML-KEM-768 and ML-DSA-65
illustrate NIST's category 3 parameter sets for two different jobs. OpenSSL
3.5 introduced both families, and PyCA exposes them directly. For symmetric
encryption, the two examples show the same authenticated-encryption interface
with 256-bit keys. [NIST standards](https://csrc.nist.gov/projects/post-quantum-cryptography) ·
[OpenSSL 3.5 release notes](https://docs.openssl.org/3.5/man7/ossl-guide-migration/#main-changes-from-openssl-34)

## Set up

Install [uv](https://docs.astral.sh/uv/getting-started/installation/), CMake
3.18 or newer, a C compiler, and OpenSSL development headers and libraries
version 3.5 or later. Python requires 3.11 or later. The Python wheel has its
own crypto backend. The C build uses the OpenSSL installation found by CMake.

On Ubuntu 26.04, install `build-essential cmake libssl-dev`. On macOS,
install the Xcode command-line tools and use Homebrew for CMake and OpenSSL.
When CMake finds an older installation, pass the intended prefix explicitly,
for example `cmake -S . -B build -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"`
for Homebrew's openssl@3 formula.

From the repository root, run:

```sh
make install
make test
make check
make docs-test
mkdir -p lab
```

The walkthroughs use a POSIX shell, a fresh `lab/` directory, and paths relative
to the repository root. Keep that directory private. The examples create new
output files, including unencrypted private keys and raw shared secrets. Use
disposable keys and small local files. Each program holds a complete message
in memory.

On Windows, use a Visual Studio developer shell, CMake, uv and a 64-bit
OpenSSL 3.5+ SDK. Put its DLL directory on `PATH` and set `OPENSSL_ROOT_DIR`
to the SDK prefix if CMake needs help finding it. Build and test with:

```powershell
uv sync --locked
cmake -S . -B build -A x64
cmake --build build --config Release
uv run --locked pytest
```

Use a private working directory on Windows so new keys inherit an appropriate
access-control list. On POSIX, private outputs are created with owner-only
permissions.

## Files and trust

Both languages serialize public keys as PEM SubjectPublicKeyInfo and private
keys as PEM PKCS#8. File extensions are for the reader's convenience. The
algorithm argument specifies what key the reader expects.

A public key can travel openly, but each recipient needs a trusted way to
associate it with its owner. Copying both a message and its alleged signer's
public key from an untrusted source gives the sender control over both.

## Development and publication

`make build` builds the C programs. `make test` builds them and runs pytest
against both implementations. `make docs` serves a local preview. GitHub
Actions tests pull requests and builds the documentation. The Pages workflow
deploys the reviewed default branch. Select **GitHub Actions** under
**Settings → Pages → Build and deployment** when enabling publication.
