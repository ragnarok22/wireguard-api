"""Online, application-consistent snapshots and offline archive validation."""

import base64
import hashlib
import os
import sqlite3
import stat
import tarfile
import tempfile
import time
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, BinaryIO

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from pydantic import AwareDatetime, BaseModel, ConfigDict

from backup_crypto import CHUNK, MAX_ARCHIVE, decrypt, encrypt
from bootstrap import pinned_key
from errors import StorageError
from keys import read_private
from psk import load_cipher
from settings import NodeBinding
from storage import Store
from storage_lock import StorageLock, directory_lock
from storage_schema import SCHEMA_VERSION
from version import VERSION

DATABASE = "peers.sqlite3"
REQUIRED = {DATABASE, f"{DATABASE}.initialized", "bootstrap.json", "server_private.key"}
OPTIONAL = {"psk_master.key", "peers.json"}
MANIFEST = "manifest.json"
MAX_MANIFEST = 4096
MAX_AUXILIARY = 16 * 1024**2


class Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    format_version: int
    app_version: str
    schema_version: int
    created_at: AwareDatetime
    binding: NodeBinding
    server_public_key: str
    sha256: dict[str, str]


def store_at(root: Path, binding: NodeBinding) -> Store:
    return Store(root / DATABASE, binding.interface, str(binding.server_address))


def server_identity(root: Path, binding: NodeBinding) -> str:
    key = read_private(root / "server_private.key", repair=False)
    private = X25519PrivateKey.from_private_bytes(base64.b64decode(key))
    public = base64.b64encode(private.public_key().public_bytes_raw()).decode()
    expected = pinned_key(
        root / "bootstrap.json",
        {"interface": binding.interface, "server_address": str(binding.server_address)},
        repair=False,
    )
    if public != expected:
        raise StorageError("Server key does not match pinned identity")
    return public


def _check(root: Path, binding: NodeBinding) -> str:
    public = server_identity(root, binding)
    if (root / "psk_master.key").exists():
        load_cipher(root / "psk_master.key", repair=False)
    store_at(root, binding).inspect()
    return public


def _private_file(path: Path) -> BinaryIO:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    return os.fdopen(fd, "wb")


def _reserve_node_file(name: str, size: int, remaining: int) -> int:
    if not 0 <= size <= remaining or (name != DATABASE and size > MAX_AUXILIARY):
        raise StorageError("Unsafe node file: exceeds backup size limit")
    return remaining - size


def _copy_exact(source: IO[bytes], output: BinaryIO, size: int) -> None:
    """Reject a file that shrank or grew since its size was checked."""
    while size:
        block = source.read(min(size, CHUNK))
        if not block:
            raise StorageError("Truncated backup entry")
        output.write(block)
        size -= len(block)
    if source.read(1):
        raise StorageError("Backup entry exceeds expected size")


def _snapshot(root: Path, stage: Path, binding: NodeBinding) -> datetime:
    """Serialize with provisioning (including first PSK), deletions and telemetry."""
    lock = StorageLock(root / f"{DATABASE}.lock", 5)
    with (
        directory_lock(root),
        lock.acquire(read_only=True),
        store_at(root, binding).read_only() as db,
    ):
        created = datetime.now(UTC)
        deadline = time.monotonic() + 4

        def progress(status: int, remaining: int, total: int) -> None:
            if time.monotonic() > deadline:
                raise StorageError("Snapshot timed out; retry or use an offline backup")

        # Count committed pages, including the WAL, in the same read transaction.
        pages = db.execute("PRAGMA page_count").fetchone()[0]
        page_size = db.execute("PRAGMA page_size").fetchone()[0]
        remaining = _reserve_node_file(DATABASE, pages * page_size, MAX_ARCHIVE)
        for name in (REQUIRED - {DATABASE}) | (OPTIONAL & set(os.listdir(root))):
            fd = os.open(root / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as source:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    raise StorageError("Invalid node file")
                remaining = _reserve_node_file(name, info.st_size, remaining)
                with _private_file(stage / name) as output:
                    _copy_exact(source, output, info.st_size)

        _private_file(stage / DATABASE).close()
        with closing(sqlite3.connect(stage / DATABASE)) as destination:
            db.backup(destination, pages=256, progress=progress)
            destination.execute("PRAGMA journal_mode = DELETE")
        return created


def _hashes(root: Path, names: set[str]) -> dict[str, str]:
    result = {}
    for name in names:
        with (root / name).open("rb") as stream:
            result[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    return result


def backup(root: Path, binding: NodeBinding, password: bytes, output: BinaryIO) -> None:
    with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryFile() as raw:
        stage = Path(directory)
        created = _snapshot(root, stage, binding)
        public = _check(stage, binding)
        names = REQUIRED | (OPTIONAL & set(os.listdir(stage)))
        manifest = Manifest(
            format_version=1,
            app_version=VERSION,
            schema_version=SCHEMA_VERSION,
            created_at=created,
            binding=binding,
            server_public_key=public,
            sha256=_hashes(stage, names),
        )
        payload = manifest.model_dump_json().encode()
        if len(payload) > MAX_MANIFEST:
            raise StorageError("Backup manifest exceeds size limit")
        with _private_file(stage / MANIFEST) as stream:
            stream.write(payload)
        with tarfile.open(fileobj=raw, mode="w:gz", format=tarfile.USTAR_FORMAT) as tar:
            for name in sorted(names | {MANIFEST}):
                tar.add(stage / name, arcname=name, recursive=False)
        encrypt(raw, output, password)


def _unpack(raw: BinaryIO, stage: Path) -> set[str]:
    """Copy only flat, known regular files. Ignore tar ownership and mode bits."""
    names: set[str] = set()
    remaining = MAX_ARCHIVE
    with tarfile.open(fileobj=raw, mode="r:gz") as tar:
        for member in tar:
            name = member.name
            if (
                name not in REQUIRED | OPTIONAL | {MANIFEST}
                or name in names
                or member.type != tarfile.REGTYPE
                or member.issparse()
                or (name == MANIFEST and not 0 <= member.size <= MAX_MANIFEST)
            ):
                raise StorageError("Unsafe or unexpected archive entry")
            if name != MANIFEST:
                remaining = _reserve_node_file(name, member.size, remaining)
            names.add(name)
            source = tar.extractfile(member)
            if source is None:
                raise StorageError("Unreadable archive entry")
            with source, _private_file(stage / name) as output:
                os.fchmod(output.fileno(), 0o600)
                _copy_exact(source, output, member.size)
                output.flush()
                os.fsync(output.fileno())
    if not REQUIRED | {MANIFEST} <= names:
        raise StorageError("Incomplete node backup")
    return names - {MANIFEST}


def verify(
    archive: BinaryIO, password: bytes, stage: Path, target: NodeBinding | None = None
) -> Manifest:
    """Fully validate an isolated candidate before allowing it to replace a node."""
    with tempfile.TemporaryFile() as raw:
        decrypt(archive, raw, password)
        names = _unpack(raw, stage)
    manifest_file = stage / MANIFEST
    manifest = Manifest.model_validate_json(manifest_file.read_bytes())
    manifest_file.unlink()
    if (
        manifest.format_version != 1
        or manifest.app_version != VERSION
        or manifest.schema_version != SCHEMA_VERSION
    ):
        raise StorageError("Incompatible backup; use the original application version")
    if target is not None and target != manifest.binding:
        raise StorageError("Backup does not match configured interface and address")
    if manifest.sha256 != _hashes(stage, names):
        raise StorageError("Backup file digest mismatch")
    if _check(stage, manifest.binding) != manifest.server_public_key:
        raise StorageError("Backup identity mismatch")
    return manifest
