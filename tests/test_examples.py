"""Exercise the documented file formats through the two public command lines."""

import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import mock_open, patch

import pytest
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
C = [str(BUILD / ("pce.exe" if os.name == "nt" else "pce"))]
PYTHON = [sys.executable, str(ROOT / "examples/pce.py")]
DIRECTIONS = pytest.mark.parametrize(
    ("sender", "receiver"), [(C, PYTHON), (PYTHON, C)], ids=["C-to-Python", "Python-to-C"]
)


def run(command, *args, fail=False):
    result = subprocess.run([*command, *map(str, args)], capture_output=True, check=False)
    assert result.returncode == (1 if fail else 0), result.stderr.decode(errors="replace")
    return result.stdout


@pytest.fixture(autouse=True)
def working_directory(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)


@DIRECTIONS
@pytest.mark.parametrize("algorithm", ["aes256gcm", "chacha20poly1305"])
@pytest.mark.parametrize("message", [b"", bytes(range(256))])
def test_authenticated_encryption(sender, receiver, algorithm, message):
    Path("input").write_bytes(message)
    run(sender, "symkey", "key")
    run(sender, "encrypt", algorithm, "key", "input", "sealed", "café 1")
    run(receiver, "decrypt", algorithm, "key", "sealed", "opened", "café 1")
    assert Path("opened").read_bytes() == message
    sealed = Path("sealed").read_bytes()
    assert len(sealed) == 12 + len(message) + 16
    run(receiver, "decrypt", algorithm, "key", "sealed", "bad", "café 2", fail=True)
    assert not Path("bad").exists()
    for invalid in (sealed[:-1] + bytes([sealed[-1] ^ 1]), sealed[:11]):
        Path("invalid").write_bytes(invalid)
        run(receiver, "decrypt", algorithm, "key", "invalid", "bad", "café 1", fail=True)
        assert not Path("bad").exists()
    run(sender, "encrypt", algorithm, "key", "input", "another", "café 1")
    assert Path("another").read_bytes()[:12] != sealed[:12]


@DIRECTIONS
@pytest.mark.parametrize("algorithm", ["ed25519", "mldsa65"])
def test_signature(sender, receiver, algorithm):
    # Import the issuer's key in the other language for both signing and verification.
    run(sender, "keygen", algorithm, "private", "public")
    Path("message").write_bytes(b"example\0message")
    run(receiver, "sign", algorithm, "private", "message", "sig")
    run(sender, "verify", algorithm, "public", "message", "sig")
    run(receiver, "verify", algorithm, "public", "message", "sig")
    run(sender, "keygen", algorithm, "unrelated", "wrong-public")
    run(receiver, "verify", algorithm, "wrong-public", "message", "sig", fail=True)
    Path("message").write_bytes(b"changed")
    run(receiver, "verify", algorithm, "public", "message", "sig", fail=True)


@DIRECTIONS
def test_agreement(sender, receiver):
    run(sender, "keygen", "x25519", "alice", "alice.pub")
    run(receiver, "keygen", "x25519", "bob", "bob.pub")
    run(sender, "derive", "x25519", "alice", "bob.pub", "alice.key")
    run(receiver, "derive", "x25519", "bob", "alice.pub", "bob.key")
    assert len(Path("alice.key").read_bytes()) == 32
    assert Path("alice.key").read_bytes() == Path("bob.key").read_bytes()


@DIRECTIONS
def test_encapsulation(sender, receiver):
    run(receiver, "keygen", "mlkem768", "private", "public")
    run(sender, "encapsulate", "mlkem768", "public", "ct", "sent")
    run(receiver, "decapsulate", "mlkem768", "private", "ct", "got")
    # The sender can also import the recipient's PKCS#8 representation.
    run(sender, "decapsulate", "mlkem768", "private", "ct", "imported")
    assert Path("imported").read_bytes() == Path("got").read_bytes()
    assert len(Path("sent").read_bytes()) == 32
    assert Path("sent").read_bytes() == Path("got").read_bytes()
    ciphertext = Path("ct").read_bytes()
    assert len(ciphertext) == 1088
    # ML-KEM implicitly rejects an invalid, correctly sized ciphertext.
    Path("ct").write_bytes(bytes([ciphertext[0] ^ 1]) + ciphertext[1:])
    run(receiver, "decapsulate", "mlkem768", "private", "ct", "unrelated")
    assert Path("unrelated").read_bytes() != Path("sent").read_bytes()
    Path("ct").write_bytes(ciphertext[:-1])
    run(receiver, "decapsulate", "mlkem768", "private", "ct", "bad", fail=True)
    assert not Path("bad").exists()


@pytest.mark.parametrize("command", [C, PYTHON], ids=["C", "Python"])
def test_key_handling(command):
    run(command, "keygen", "ed25519", "private", "public")
    if os.name == "posix":
        assert Path("private").stat().st_mode & 0o077 == 0
    private = Path("private").read_bytes()
    run(command, "symkey", "private", fail=True)
    assert Path("private").read_bytes() == private
    run(command, "sign", "mldsa65", "private", "public", "sig", fail=True)
    assert not Path("sig").exists()
    run(command, "keygen", "ed25519", "fresh", "public", fail=True)
    assert not Path("fresh").exists()


@pytest.mark.parametrize(
    "command",
    [
        [str(BUILD / ("password_kdf.exe" if os.name == "nt" else "password_kdf"))],
        [sys.executable, str(ROOT / "examples/password_kdf.py")],
    ],
    ids=["C", "Python"],
)
def test_password_derivation(command):
    salt, verifier = map(bytes.fromhex, run(command).decode().splitlines())
    assert len(salt) == 16
    Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=65536).verify(
        b"classroom password", verifier
    )


@pytest.mark.parametrize("command", [C, PYTHON], ids=["C", "Python"])
def test_aes_gcm_reference_envelope(command):
    # AES-256-GCM with an all-zero key and IV, empty plaintext and empty AAD.
    # A fixed nonce is exclusively for this decryption vector.
    Path("key").write_bytes(bytes(32))
    tag = bytes.fromhex("530f8afbc74536b9a963b4f1c4cb738b")
    Path("old-format").write_bytes(bytes(12) + tag)
    run(command, "decrypt", "aes256gcm", "key", "old-format", "empty", "")
    assert Path("empty").read_bytes() == b""


@pytest.mark.parametrize("algorithm", ["ed25519", "x25519", "mldsa65", "mlkem768"])
def test_c_keygen_obeys_provider_policy(algorithm, monkeypatch, tmp_path):
    # Load only the default provider, then require a FIPS implementation.
    config = tmp_path / "openssl.cnf"
    config.write_text(
        "openssl_conf = init\n"
        "[init]\nproviders = providers\nalg_section = properties\n"
        "[providers]\ndefault = default_provider\n"
        "[default_provider]\nactivate = 1\n"
        "[properties]\ndefault_properties = fips=yes\n",
        encoding="ascii",
    )
    monkeypatch.setenv("OPENSSL_CONF", str(config))
    run(C, "keygen", algorithm, "private", "public", fail=True)
    assert not Path("private").exists()
    assert not Path("public").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX argv accepts arbitrary bytes")
@pytest.mark.parametrize("command", ["encrypt", "decrypt"])
def test_c_rejects_non_utf8_aad(command):
    run(C, "symkey", "key")
    Path("input").write_bytes(b"message")
    run(C, "encrypt", "aes256gcm", "key", "input", "sealed", "café")
    source = "input" if command == "encrypt" else "sealed"
    result = subprocess.run(
        [*C, command, "aes256gcm", "key", source, "output", b"caf\xe9"],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 1
    assert b"UTF-8" in result.stderr
    assert not Path("output").exists()


@pytest.mark.parametrize("command", [C, PYTHON], ids=["C", "Python"])
@pytest.mark.parametrize(
    ("operation", "algorithm", "size"),
    [
        ("encrypt", "aes256gcm", 32),
        ("decapsulate", "mlkem768", 1088),
        ("verify", "ed25519", 64),
        ("verify", "mldsa65", 3309),
    ],
)
def test_fixed_size_inputs(command, operation, algorithm, size):
    Path("message").write_bytes(b"sample")
    if operation == "encrypt":
        args = ["malformed", "message", "output", "label"]
    else:
        run(command, "keygen", algorithm, "private", "public")
        if operation == "decapsulate":
            args = ["private", "malformed", "output"]
        else:
            args = ["public", "message", "malformed"]

    for length in (size - 1, size + 1):
        Path("malformed").write_bytes(bytes(length))
        result = subprocess.run(
            [*command, operation, algorithm, *args], capture_output=True, check=False
        )
        assert result.returncode == 1
        assert f"exactly {size} bytes".encode() in result.stderr
        assert not Path("output").exists()


def test_python_fixed_size_reader_bounds_read(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "examples"))
    from file_io import read_exact

    # A length check after an unbounded read would also reject this key.
    opened = mock_open(read_data=bytes(4096))
    with patch.object(Path, "open", opened), pytest.raises(ValueError, match="exactly 32 bytes"):
        read_exact(Path("key"), 32)
    opened().read.assert_called_once_with(33)


def test_password_kdf_reports_stdout_error():
    target = Path("read-only-output")
    target.write_bytes(b"original")
    with target.open("rb") as read_only:
        result = subprocess.run(
            [BUILD / ("password_kdf.exe" if os.name == "nt" else "password_kdf")],
            stdout=read_only,
            stderr=subprocess.PIPE,
            check=False,
        )
    assert result.returncode == 1
    assert b"stdout" in result.stderr
    assert target.read_bytes() == b"original"


@pytest.mark.parametrize(
    ("algorithm", "args"),
    [
        ("ed25519", ["verify", "ed25519", "public", "message", "signature"]),
        ("x25519", ["derive", "x25519", "private", "public", "output"]),
        ("mlkem768", ["encapsulate", "mlkem768", "public", "ciphertext", "output"]),
    ],
)
def test_c_encrypted_public_pem_is_noninteractive(algorithm, args):
    run(C, "keygen", algorithm, "private", "public")
    public = Path("public")
    header, body = public.read_bytes().split(b"\n", 1)
    public.write_bytes(
        header + b"\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC," + b"00" * 16 + b"\n\n" + body
    )
    result = subprocess.run(
        [*C, *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        start_new_session=os.name == "posix",
        timeout=10,
        check=False,
    )
    assert result.returncode == 1
    assert b"enter pem pass phrase" not in (result.stderr + result.stdout).lower()


@pytest.mark.parametrize("command", [C, PYTHON], ids=["C", "Python"])
def test_pair_open_failure_leaves_published_name_alone(command):
    # A late failure exercises cleanup deterministically, without a race.
    run(command, "keygen", "ed25519", "first", "missing-dir/second", fail=True)
    assert Path("first").read_bytes() == b""
    assert not Path("missing-dir/second").exists()
