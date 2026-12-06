"""Ed25519 key management, passphrase encryption, and streaming SHA-256 signing/verification."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .config import restrict_permissions

DEFAULT_CHUNK_SIZE = 65536  # 64 KB
ED25519_SIG_LENGTH = 64


class CryptoError(Exception):
    """Raised when cryptographic operations fail."""


def compute_sha256_streaming(file_path: Path, chunk_size: int = DEFAULT_CHUNK_SIZE) -> str:
    """Compute SHA-256 hex digest using fixed-size streaming chunks to keep RAM flat."""
    hasher = hashlib.sha256()
    with open(file_path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def generate_ed25519_keypair(
    private_path: Path,
    public_path: Path,
    passphrase: Optional[bytes] = None,
    require_passphrase: bool = True,
) -> None:
    """Generate an Ed25519 keypair, encrypting the private key with PKCS#8 passphrase."""
    if require_passphrase and not passphrase:
        raise CryptoError("A non-empty passphrase is required for private key protection.")

    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    encryption = (
        serialization.BestAvailableEncryption(passphrase)
        if passphrase
        else serialization.NoEncryption()
    )

    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    private_path.write_bytes(priv_pem)
    restrict_permissions(private_path, is_dir=False)
    public_path.write_bytes(pub_pem)


def load_private_key(private_path: Path, passphrase: Optional[bytes]) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from PEM."""
    if not private_path.exists():
        raise CryptoError(f"Private key not found: {private_path}")
    try:
        key = serialization.load_pem_private_key(
            private_path.read_bytes(),
            password=passphrase,
        )
    except Exception as exc:
        raise CryptoError(f"Failed to unlock private key {private_path}: {exc}") from exc

    if not isinstance(key, Ed25519PrivateKey):
        raise CryptoError(f"Key {private_path} is not an Ed25519 private key.")
    return key


def load_public_key(public_path: Path) -> Ed25519PublicKey:
    """Load an Ed25519 public key from PEM."""
    if not public_path.exists():
        raise CryptoError(f"Public key not found: {public_path}")
    try:
        key = serialization.load_pem_public_key(public_path.read_bytes())
    except Exception as exc:
        raise CryptoError(f"Failed to load public key {public_path}: {exc}") from exc

    if not isinstance(key, Ed25519PublicKey):
        raise CryptoError(f"Key {public_path} is not an Ed25519 public key.")
    return key


def sign_file_sha256(
    file_path: Path,
    private_key_path: Path,
    passphrase: Optional[bytes],
    sig_out_path: Path,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> str:
    """
    Compute streaming SHA-256 of `file_path`, sign the 32-byte digest with Ed25519,
    and write the detached 64-byte signature to `sig_out_path`.
    Returns the lowercase hex SHA-256 digest.
    """
    sha256_hex = compute_sha256_streaming(file_path, chunk_size=chunk_size)
    digest_bytes = bytes.fromhex(sha256_hex)
    private_key = load_private_key(private_key_path, passphrase)
    signature = private_key.sign(digest_bytes)
    sig_out_path.write_bytes(signature)
    return sha256_hex


def verify_file_signature(
    file_path: Path,
    sig_path: Path,
    public_key_path: Path,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> Tuple[bool, str]:
    """
    Verify `file_path` against detached `sig_path` using `public_key_path`.
    Returns (is_valid, detail_or_sha256_hex).
    """
    if not file_path.exists():
        return False, f"Target file missing: {file_path}"
    if not sig_path.exists():
        return False, f"Detached signature missing: {sig_path}"

    try:
        sig_bytes = sig_path.read_bytes()
    except OSError as exc:
        return False, f"Cannot read signature file: {exc}"

    if len(sig_bytes) != ED25519_SIG_LENGTH:
        return False, f"Invalid Ed25519 signature length ({len(sig_bytes)} bytes, expected {ED25519_SIG_LENGTH})."

    try:
        public_key = load_public_key(public_key_path)
        sha256_hex = compute_sha256_streaming(file_path, chunk_size=chunk_size)
        digest_bytes = bytes.fromhex(sha256_hex)
        public_key.verify(sig_bytes, digest_bytes)
        return True, sha256_hex
    except InvalidSignature:
        return False, "Cryptographic signature verification FAILED (file or .sig tampered)."
    except Exception as exc:
        return False, f"Verification error: {exc}"
