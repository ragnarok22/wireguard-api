"""Versioned, authenticated backup envelope. Never parse unauthenticated data."""

import os
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from errors import StorageError

# Version 1 fixes the KDF work factor, salt, nonce and trailing tag lengths.
MAGIC = b"WGAPI\x01"
CHUNK = 1024 * 1024
MAX_ARCHIVE = 4 * 1024**3


def _cipher(password: bytes, header: bytes) -> Cipher[modes.GCM]:
    if not password.strip() or len(password) > 4096:
        raise StorageError("Expected a nonempty backup passphrase (max 4096 bytes)")
    key = Argon2id(
        salt=header[-28:-12], length=32, iterations=3, lanes=4, memory_cost=65536
    ).derive(password)
    return Cipher(algorithms.AES(key), modes.GCM(header[-12:]))


def encrypt(source: BinaryIO, output: BinaryIO, password: bytes) -> None:
    if source.seek(0, os.SEEK_END) > MAX_ARCHIVE:
        raise StorageError("Backup exceeds size limit")
    source.seek(0)
    header = MAGIC + os.urandom(28)
    writer = _cipher(password, header).encryptor()
    writer.authenticate_additional_data(header)
    output.write(header)
    while block := source.read(CHUNK):
        output.write(writer.update(block))
    output.write(writer.finalize() + writer.tag)


def decrypt(source: BinaryIO, temporary: BinaryIO, password: bytes) -> None:
    size = source.seek(0, os.SEEK_END) - len(MAGIC) - 28 - 16
    source.seek(0)
    header = source.read(len(MAGIC) + 28)
    if not header.startswith(MAGIC) or not 0 < size <= MAX_ARCHIVE:
        raise StorageError("Invalid or unsupported encrypted backup format")
    reader = _cipher(password, header).decryptor()
    reader.authenticate_additional_data(header)
    while size:
        block = source.read(min(CHUNK, size))
        if not block:
            raise StorageError("Truncated backup")
        temporary.write(reader.update(block))
        size -= len(block)
    try:
        temporary.write(reader.finalize_with_tag(source.read(16)))
    except InvalidTag, ValueError:
        raise StorageError("Incorrect passphrase or damaged backup") from None
    temporary.seek(0)
