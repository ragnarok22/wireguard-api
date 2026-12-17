"""Authenticated storage for per-peer WireGuard preshared keys."""

import base64
import hashlib
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from errors import StorageError
from keys import publish_private, read_private, validate_key


def validate_psk(value: str) -> str:
    if validate_key(value) == base64.b64encode(bytes(32)).decode():
        raise ValueError("An all-zero key disables WireGuard PSK protection")
    return value


def psk_digest(value: str) -> bytes:
    return hashlib.sha256(validate_psk(value).encode("ascii")).digest()


def load_cipher(path: Path, *, create: bool = False, repair: bool = True) -> AESGCM:
    """Only allow a new master key when the database has no PSKs."""
    try:
        if create and not path.exists():
            key = AESGCM.generate_key(bit_length=256)
            publish_private(path, base64.b64encode(key).decode() + "\n")
        return AESGCM(base64.b64decode(validate_psk(read_private(path, repair=repair))))
    except OSError, ValueError:
        raise StorageError("PSK master key is missing or invalid") from None


def seal(cipher: AESGCM, peer_id: str, public_key: str, psk: str) -> bytes:
    nonce = os.urandom(12)
    identity = f"{peer_id}:{public_key}".encode()
    return nonce + cipher.encrypt(nonce, psk.encode("ascii"), identity)


def unseal(
    cipher: AESGCM, peer_id: str, public_key: str, sealed: bytes, digest: bytes
) -> str:
    try:
        identity = f"{peer_id}:{public_key}".encode()
        psk = cipher.decrypt(sealed[:12], sealed[12:], identity).decode("ascii")
        if psk_digest(psk) != digest:
            raise ValueError
        return psk
    except InvalidTag, ValueError, TypeError:
        raise StorageError("Cannot authenticate stored PSK") from None
