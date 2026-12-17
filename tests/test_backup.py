"""Encrypted checkpoint round trips, failure isolation and live writer fencing."""

import io
import json
import os
import sqlite3
import tarfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Event

import pytest
from conftest import public_key

import backup
import backup_crypto
from backup import DATABASE, MANIFEST, store_at
from errors import StorageError
from settings import NodeBinding
from storage_lock import StorageLock

BINDING = NodeBinding()
PASSWORD = b"sufficiently long passphrase"


def snapshot(root):
    archive = io.BytesIO()
    backup.backup(root, BINDING, PASSWORD, archive)
    return archive


def test_live_snapshot_keeps_committed_wal_and_master_key(node_dir, tmp_path):
    store = store_at(node_dir, BINDING)
    (node_dir / "peers.json").write_text("{}")
    (node_dir / ".env").write_text("secret-no-export")
    with closing(sqlite3.connect(store.path)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        record, operation = store.create_peer(
            public_key(2), "10.13.13.2", "request", "fingerprint", public_key(3)
        )
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM peers")
        archive = snapshot(node_dir)
    assert (node_dir / "server_private.key").read_bytes() not in archive.getvalue()
    stage = tmp_path / "stage"
    stage.mkdir()
    manifest = backup.verify(archive, PASSWORD, stage, BINDING)
    assert set(manifest.sha256) == backup.REQUIRED | backup.OPTIONAL
    assert set(os.listdir(stage)) == set(manifest.sha256)
    assert all(path.stat().st_mode & 0o777 == 0o600 for path in stage.iterdir())
    restored = store_at(stage, BINDING)
    assert restored.find_request("request") == operation
    assert restored.get_peer(record.id) == record
    assert restored.peer_psk(record) == public_key(3)


def test_backup_serializes_first_psk_but_releases_lock_before_compression(
    node_dir, tmp_path, monkeypatch
):
    store = store_at(node_dir, BINDING)
    start = Event()
    original = backup._check

    def checking(*args):
        with StorageLock(node_dir / f"{DATABASE}.lock", 0).acquire():
            return original(*args)

    def capture():
        start.set()
        return snapshot(node_dir)

    monkeypatch.setattr(backup, "_check", checking)
    with ThreadPoolExecutor() as executor:
        with store.lock():
            future = executor.submit(capture)
            assert start.wait(2)
            first, _ = store.create_peer(public_key(1), "10.13.13.2", psk=public_key(2))
            second, _ = store.create_peer(public_key(3), "10.13.13.3")
            deletion = store.request_delete(second.id)
            store.complete_operation(deletion.id)
        archive = future.result(timeout=10)
    stage = tmp_path / "restored"
    stage.mkdir()
    backup.verify(archive, PASSWORD, stage)
    restored = store_at(stage, BINDING)
    assert restored.peer_psk(first) == public_key(2)
    assert restored.get_peer(second.id) is None
    assert restored.get_operation(deletion.id).status == "complete"


def test_authenticated_before_unpacking(node_dir, tmp_path):
    data = snapshot(node_dir).getvalue()
    assert data != snapshot(node_dir).getvalue()
    stage = tmp_path / "stage"
    stage.mkdir()
    for content, secret in (
        (data, b"wrong"),
        (data[:-1], PASSWORD),
        (data + b"a", PASSWORD),
        (b"bad", PASSWORD),
        (data[:10] + bytes([data[10] ^ 1]) + data[11:], PASSWORD),
        (data, b""),
    ):
        with pytest.raises(StorageError):
            backup.verify(io.BytesIO(content), secret, stage)
        assert not list(stage.iterdir())


def test_crypto_limits_and_interrupted_read(monkeypatch):
    class Interrupted(io.BytesIO):
        def read(self, size):
            return super().read(size) if not self.tell() else b""

    data = io.BytesIO()
    backup_crypto.encrypt(io.BytesIO(b"test"), data, PASSWORD)
    with pytest.raises(StorageError, match="Truncated"):
        backup_crypto.decrypt(Interrupted(data.getvalue()), io.BytesIO(), PASSWORD)
    monkeypatch.setattr(backup_crypto, "MAX_ARCHIVE", 1)
    with pytest.raises(StorageError, match="size limit"):
        backup_crypto.encrypt(io.BytesIO(b"test"), data, PASSWORD)


@pytest.mark.parametrize("issue", ["limit", "timeout", "fifo", "mismatch"])
def test_snapshot_fails_closed(node_dir, monkeypatch, issue):
    if issue == "limit":
        monkeypatch.setattr(backup, "MAX_ARCHIVE", 1)
    elif issue == "timeout":
        ticks = iter([0, 0, 10])
        monkeypatch.setattr(backup.time, "monotonic", lambda: next(ticks))
    elif issue == "fifo":
        os.mkfifo(node_dir / "peers.json")
    else:
        (node_dir / "server_private.key").write_text(public_key(7))
    with pytest.raises(StorageError):
        snapshot(node_dir)


@pytest.mark.parametrize(
    "issue",
    [
        "missing",
        "link",
        "duplicate",
        "traversal",
        "format",
        "schema",
        "version",
        "identity",
        "digest",
        "binding",
        "unreadable",
    ],
)
def test_authenticated_but_invalid_archive(node_dir, tmp_path, monkeypatch, issue):
    raw = io.BytesIO()
    backup_crypto.decrypt(snapshot(node_dir), raw, PASSWORD)
    edited = io.BytesIO()
    with (
        tarfile.open(fileobj=raw, mode="r:gz") as source,
        tarfile.open(fileobj=edited, mode="w:gz") as target,
    ):
        for item in source:
            data = source.extractfile(item).read()
            if item.name == MANIFEST:
                if issue == "missing":
                    continue
                manifest = json.loads(data)
                manifest.update(
                    {
                        "format": {"format_version": 5},
                        "schema": {"schema_version": 4},
                        "version": {"app_version": "999.0.0"},
                        "identity": {"server_public_key": public_key(8)},
                        "digest": {"sha256": {}},
                    }.get(issue, {})
                )
                data = json.dumps(manifest).encode()
                item.size = len(data)
                if issue == "traversal":
                    item.name = "../escaped"
                if issue == "link":
                    item.type = tarfile.SYMTYPE
                    item.linkname = "../escaped"
                    item.size = 0
                if issue == "duplicate":
                    target.addfile(item, io.BytesIO(data))
            target.addfile(item, io.BytesIO(data))
    archive = io.BytesIO()
    backup_crypto.encrypt(edited, archive, PASSWORD)
    stage = tmp_path / "stage"
    stage.mkdir()
    if issue == "unreadable":
        monkeypatch.setattr(tarfile.TarFile, "extractfile", lambda *args: None)
    target = NodeBinding(interface="wg8") if issue == "binding" else None
    with pytest.raises(StorageError):
        backup.verify(archive, PASSWORD, stage, target)
    assert not (tmp_path / "escaped").exists()


@pytest.mark.parametrize(
    "issue",
    ["missing", "symlink", "psk", "schema", "migration", "foreign_key"],
)
def test_inspection_never_initializes_or_repairs(node_dir, issue):
    store = store_at(node_dir, BINDING)
    if issue == "missing":
        (node_dir / f"{DATABASE}.initialized").unlink()
    elif issue == "symlink":
        store.path.unlink()
        store.path.symlink_to(node_dir / "bootstrap.json")
    elif issue == "psk":
        store.create_peer(public_key(2), "10.13.13.2", psk=public_key(3))
        (node_dir / "psk_master.key").write_text(public_key(5))
    else:
        with closing(sqlite3.connect(store.path)) as db, db:
            db.execute(
                {
                    "schema": "CREATE TABLE extra (bad INTEGER)",
                    "migration": "UPDATE metadata SET migrated=0",
                    "foreign_key": "INSERT INTO peer_usage VALUES "
                    "('missing','0','0',NULL,NULL,NULL,NULL,0)",
                }[issue]
            )
    before = {p: p.read_bytes() for p in node_dir.iterdir()}
    with pytest.raises(StorageError):
        store.inspect()
    assert {p: p.read_bytes() for p in node_dir.iterdir()} == before
