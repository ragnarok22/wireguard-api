"""Online, application-consistent snapshots and offline archive validation."""

import base64
import hashlib
import os
import shutil
import sqlite3
import stat
import tarfile
import tempfile
import time
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from pydantic import AwareDatetime, BaseModel, ConfigDict

from backup_crypto import MAX_ARCHIVE, decrypt, encrypt
from bootstrap import pinned_key
from errors import StorageError
from keys import read_private
from psk import load_cipher
from settings import NodeBinding
from storage import SCHEMA_VERSION, Store
from storage_lock import StorageLock, directory_lock
from version import VERSION

DATABASE = "peers.sqlite3"
REQUIRED = {DATABASE, f"{DATABASE}.initialized", "bootstrap.json", "server_private.key"}
OPTIONAL = {"psk_master.key", "peers.json"}
MANIFEST = "manifest.json"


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


def _snapshot(root: Path, stage: Path, binding: NodeBinding) -> datetime:
    """Serialize with provisioning (including first PSK), deletions and telemetry."""
    lock = StorageLock(root / f"{DATABASE}.lock", 5)
    with directory_lock(root), lock.acquire(read_only=True):
        created = datetime.now(UTC)
        deadline = time.monotonic() + 4

        def progress(status: int, remaining: int, total: int) -> None:
            if time.monotonic() > deadline:
                raise StorageError("Snapshot timed out; retry or use an offline backup")

        with (
            store_at(root, binding).read_only() as db,
            closing(sqlite3.connect(stage / DATABASE)) as destination,
        ):
            db.backup(destination, pages=256, progress=progress)
            destination.execute("PRAGMA journal_mode = DELETE")
        for name in (REQUIRED - {DATABASE}) | (OPTIONAL & set(os.listdir(root))):
            fd = os.open(root / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as source:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_size > 16 * 1024**2:
                    raise StorageError("Invalid node file")
                with (stage / name).open("xb") as output:
                    shutil.copyfileobj(source, output)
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
        if sum((stage / name).stat().st_size for name in names) > MAX_ARCHIVE:
            raise StorageError("Node exceeds backup size limit")
        manifest = Manifest(
            format_version=1,
            app_version=VERSION,
            schema_version=SCHEMA_VERSION,
            created_at=created,
            binding=binding,
            server_public_key=public,
            sha256=_hashes(stage, names),
        )
        (stage / MANIFEST).write_text(manifest.model_dump_json())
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
                or not 0 <= member.size <= remaining
                or (name == MANIFEST and member.size > 4096)
            ):
                raise StorageError("Unsafe or unexpected archive entry")
            remaining -= member.size
            names.add(name)
            source = tar.extractfile(member)
            if source is None:
                raise StorageError("Unreadable archive entry")
            with source, (stage / name).open("xb") as output:
                os.fchmod(output.fileno(), 0o600)
                shutil.copyfileobj(source, output)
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
