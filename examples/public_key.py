"""PEM keys, detached signatures, X25519 key agreement, and ML-KEM encapsulation."""

from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from file_io import read_exact, write_outputs

KEY_TYPES = {
    "ed25519": (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey),
    "mldsa65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
    "x25519": (x25519.X25519PrivateKey, x25519.X25519PublicKey),
    "mlkem768": (mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey),
}
SIGNATURE_SIZES = {"ed25519": 64, "mldsa65": 3309}
ML_KEM_768_CIPHERTEXT_SIZE = 1088


def load_private(algorithm: str, path: Path):
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, KEY_TYPES[algorithm][0]):
        raise TypeError(f"expected a {algorithm} private key")
    return key


def load_public(algorithm: str, path: Path):
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, KEY_TYPES[algorithm][1]):
        raise TypeError(f"expected a {algorithm} public key")
    return key


def keygen(algorithm: str, private: Path, public: Path) -> None:
    private_key = KEY_TYPES[algorithm][0].generate()
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    write_outputs((private, private_pem), (public, public_pem))


def sign(algorithm: str, private: Path, message: Path, signature: Path) -> None:
    private_key = load_private(algorithm, private)
    write_outputs((signature, private_key.sign(message.read_bytes())))


def verify(algorithm: str, public: Path, message: Path, signature: Path) -> None:
    public_key = load_public(algorithm, public)
    public_key.verify(read_exact(signature, SIGNATURE_SIZES[algorithm]), message.read_bytes())
    print("Signature verified")


def derive(algorithm: str, private: Path, peer_public: Path, output: Path) -> None:
    private_key = load_private(algorithm, private)
    peer_key = load_public(algorithm, peer_public)
    shared_secret = private_key.exchange(peer_key)
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"pce-x25519-v1")
    write_outputs((output, hkdf.derive(shared_secret)))


def encapsulate(algorithm: str, public: Path, ciphertext: Path, secret: Path) -> None:
    public_key = load_public(algorithm, public)
    shared_secret, encapsulation = public_key.encapsulate()
    write_outputs((ciphertext, encapsulation), (secret, shared_secret))


def decapsulate(algorithm: str, private: Path, ciphertext: Path, secret: Path) -> None:
    private_key = load_private(algorithm, private)
    shared_secret = private_key.decapsulate(read_exact(ciphertext, ML_KEM_768_CIPHERTEXT_SIZE))
    write_outputs((secret, shared_secret))
