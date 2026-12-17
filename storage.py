"""Durable desired state; kernel changes are replayed from pending operations.

The service holds ``lock()`` across its read/allocate/kernel/write sequence.
Repository writes themselves use short SQLite transactions. Operation history
deliberately has no peer foreign key: successful deletion retains that history.
"""

import ipaddress
import os
import sqlite3
import stat
import time
from collections.abc import Generator, Iterable
from contextlib import AbstractContextManager, closing, contextmanager
from dataclasses import dataclass, field, fields, replace
from itertools import batched
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4

from errors import (
    AddressAlreadyReservedError,
    IdempotencyKeyMismatchError,
    NotFoundError,
    PskPreparationMismatchError,
    PublicKeyAlreadyExistsError,
    StorageError,
)
from keys import publish_private, validate_key
from legacy import read_legacy
from networking import client_address, is_interface_name
from psk import load_cipher, psk_digest, seal, unseal
from storage_lock import StorageLock


@dataclass(frozen=True)
class PeerRecord:
    id: str
    public_key: str
    address: str
    state: Literal["pending", "active", "deleting"]
    created_at: float
    psk_status: Literal["prepared", "enabling", "enabled", "disabling"] | None = None
    psk_digest: bytes | None = field(default=None, repr=False)

    @property
    def psk_pending(self) -> bool:
        return self.psk_status in ("enabling", "disabling")


@dataclass(frozen=True, slots=True)
class PeerUsage:
    """Committed totals and the kernel counters already included in them."""

    peer_id: str
    rx_bytes_total: int = 0
    tx_bytes_total: int = 0
    last_rx_bytes: int | None = None
    last_tx_bytes: int | None = None
    last_handshake_at: int | None = None
    last_seen_at: float | None = None


@dataclass(frozen=True)
class OperationRecord:
    """Only applied intents complete; deletion cancels a superseded pending create."""

    id: str
    peer_id: str
    kind: Literal["create", "delete"]
    status: Literal["pending", "complete", "cancelled"]
    public_key: str
    address: str
    error: str | None
    created_at: float
    request_key: str | None = None
    fingerprint: str | None = None


_MISSING_DATABASE = "Peer database missing or empty; restore a complete backup"
SCHEMA_VERSION = 3

_SCHEMA = (
    """CREATE TABLE metadata (
        singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
        version INTEGER NOT NULL, interface TEXT NOT NULL,
        server_address TEXT NOT NULL, migrated INTEGER NOT NULL CHECK(migrated IN (0,1))
    )""",
    """CREATE TABLE peers (
        id TEXT PRIMARY KEY, public_key TEXT NOT NULL UNIQUE,
        address TEXT NOT NULL UNIQUE,
        state TEXT NOT NULL CHECK(state IN ('pending','active','deleting')),
        created_at REAL NOT NULL
    )""",
    """CREATE TABLE operations (
        id TEXT PRIMARY KEY, peer_id TEXT NOT NULL,
        kind TEXT NOT NULL CHECK(kind IN ('create','delete')),
        status TEXT NOT NULL CHECK(status IN ('pending','complete','cancelled')),
        public_key TEXT NOT NULL, address TEXT NOT NULL, error TEXT,
        created_at REAL NOT NULL, request_key TEXT UNIQUE, fingerprint TEXT
    )""",
    "CREATE INDEX operation_peer ON operations(peer_id, created_at)",
    """CREATE UNIQUE INDEX operation_pending ON operations(peer_id)
        WHERE status = 'pending'""",
)

_PSK_SCHEMA = """CREATE TABLE peer_psks (
    peer_id TEXT PRIMARY KEY REFERENCES peers(id) ON DELETE CASCADE,
    preparation_id TEXT UNIQUE,
    status TEXT NOT NULL CHECK(status IN ('prepared','enabling','enabled','disabling')),
    digest BLOB NOT NULL UNIQUE CHECK(length(digest) = 32),
    sealed BLOB NOT NULL CHECK(length(sealed) = 72)
)"""

_PSK_TRANSITION_INDEX = """CREATE INDEX IF NOT EXISTS psk_in_transition
    ON peer_psks(status, peer_id) WHERE status IN ('enabling','disabling')"""

# WireGuard counters are unsigned 64-bit and lifetime totals can be larger.
# Store exact decimal strings; SQLite INTEGER is signed and REAL loses precision.
_USAGE_SCHEMA = """CREATE TABLE peer_usage (
    peer_id TEXT PRIMARY KEY REFERENCES peers(id) ON DELETE CASCADE,
    rx_bytes_total TEXT NOT NULL, tx_bytes_total TEXT NOT NULL,
    last_rx_bytes TEXT, last_tx_bytes TEXT,
    last_handshake_at INTEGER, last_seen_at REAL, sampled_at REAL NOT NULL,
    CHECK ((last_rx_bytes IS NULL) = (last_tx_bytes IS NULL))
)"""

# Ordinary reads (including telemetry) only need the desired key's digest.
_PEER_QUERY = """SELECT p.*, k.status AS psk_status,
    CASE WHEN k.status IN ('enabling','enabled') THEN k.digest END AS psk_digest
    FROM peers p LEFT JOIN peer_psks k ON p.id = k.peer_id"""

_KEY_QUERY = """SELECT p.id, p.public_key, k.sealed, k.digest
    FROM peer_psks k JOIN peers p ON p.id = k.peer_id"""


class Store:
    def __init__(
        self,
        path: Path,
        interface: str,
        server_address: str,
        legacy_path: Path | None = None,
        lock_timeout: float = 5.0,
    ) -> None:
        self.path = path.absolute()
        self._marker_path = Path(str(self.path) + ".initialized")
        self._master_path = self.path.with_name("psk_master.key")
        if not is_interface_name(interface):
            raise StorageError("Invalid storage interface name")
        self.interface = interface
        try:
            self._server = ipaddress.IPv4Interface(server_address)
        except ValueError as exc:
            raise StorageError("Invalid storage network identity") from exc
        self.server_address = str(self._server)
        self.legacy_path = legacy_path
        self.lock_timeout = lock_timeout
        self._lock = StorageLock(Path(str(self.path) + ".lock"), lock_timeout)

    def lock(self) -> AbstractContextManager[None]:
        return self._lock.acquire()

    def _has_marker(self) -> bool:
        """Only the presence of a regular file matters; never follow symlinks."""
        try:
            mode = self._marker_path.lstat().st_mode
        except FileNotFoundError:
            return False
        except OSError:
            raise StorageError(
                "Cannot read peer database initialization marker"
            ) from None
        if not stat.S_ISREG(mode):
            raise StorageError("Invalid peer database initialization marker")
        return True

    def _secure_database(self, *, create: bool) -> None:
        """Restrict permissions before SQLite writes; never replace a lost store."""
        flags = os.O_RDWR | os.O_NOFOLLOW
        if create:
            flags |= os.O_CREAT
        try:
            fd = os.open(self.path, flags, 0o600)
            with os.fdopen(fd, "r+b") as database_file:
                if not create and os.fstat(database_file.fileno()).st_size == 0:
                    raise StorageError(_MISSING_DATABASE)
                os.fchmod(database_file.fileno(), 0o600)
        except OSError as exc:
            if not create and isinstance(exc, FileNotFoundError):
                raise StorageError(_MISSING_DATABASE) from None
            raise StorageError("Cannot restrict peer storage permissions") from exc

    @contextmanager
    def _connection(self, *, write: bool = False) -> Generator[sqlite3.Connection]:
        try:
            connection = sqlite3.connect(
                self.path.as_uri() + "?mode=rw",
                uri=True,
                timeout=self.lock_timeout,
                isolation_level=None,
            )
            try:
                connection.row_factory = sqlite3.Row
                connection.execute("PRAGMA synchronous = FULL")
                connection.execute("PRAGMA foreign_keys = ON")
                if write:
                    connection.execute("BEGIN IMMEDIATE")
                yield connection
                if write:
                    connection.commit()
            finally:
                # Closing also rolls back an unfinished transaction, including when
                # COMMIT itself fails. Never claim kernel/SQLite atomicity.
                connection.close()
        except sqlite3.Error as exc:
            raise StorageError("Peer storage unavailable") from exc

    def initialize(self) -> None:
        with self.lock():
            initialized = self._has_marker()
            self._secure_database(create=not initialized)
            self._initialize_schema(initialized=initialized)
            # Publish only after commit, including upgrades from unmarked stores.
            if not initialized:
                try:
                    publish_private(self._marker_path, "initialized\n")
                except OSError:
                    raise StorageError(
                        "Cannot publish peer database initialization marker"
                    ) from None
                # Exclusive publication may have found an existing entry.
                if not self._has_marker():
                    raise StorageError("Peer database initialization marker missing")

    def _initialize_schema(self, *, initialized: bool) -> None:
        with self._connection(write=True) as connection:
            tables = self._tables(connection)
            if not tables:
                if initialized:
                    raise StorageError(_MISSING_DATABASE)
                for statement in _SCHEMA:
                    connection.execute(statement)
                connection.execute(
                    "INSERT INTO metadata VALUES (1, 1, ?, ?, 0)",
                    (self.interface, self.server_address),
                )
            v1 = {"metadata", "peers", "operations"}
            v2 = v1 | {"peer_psks"}
            v3 = v2 | {"peer_usage"}
            if tables and tables not in (v1, v2, v3):
                raise StorageError("Unrecognized peer storage schema")
            version = 3 if tables == v3 else 2 if tables == v2 else 1
            self._check_identity(connection, version)
            # Check structural corruption before trusting the migration marker.
            self._quick_check(connection)
            if version == 1:
                # Absence of a row means no PSK, including all pre-upgrade peers.
                connection.execute(_PSK_SCHEMA)
            if version < 3:
                connection.execute(_USAGE_SCHEMA)
                connection.execute("UPDATE metadata SET version = 3")
            self._check_columns(connection)
            # Existing v2 stores also need the index used by pending_count().
            connection.execute(_PSK_TRANSITION_INDEX)
            # Fail closed before the first kernel mutation, including staged keys.
            self._check_psks(connection, repair=True)
            migrated = connection.execute("SELECT migrated FROM metadata").fetchone()[0]
            if not migrated:
                if (
                    connection.execute("SELECT count(*) FROM peers").fetchone()[0]
                    or (
                        connection.execute(
                            "SELECT count(*) FROM operations"
                        ).fetchone()[0]
                    )
                ):
                    raise StorageError("Untracked inventory cannot be migrated safely")
                if initialized:
                    raise StorageError(
                        "Peer database migration flag reset; restore a complete backup"
                    )
                for public_key, address in read_legacy(self.legacy_path, self._server):
                    self._insert_peer(connection, public_key, address, None, None)
                connection.execute("UPDATE metadata SET migrated = 1")

    @staticmethod
    def _tables(connection: sqlite3.Connection) -> set[str]:
        return {
            row[0]
            for row in connection.execute(
                """SELECT name FROM sqlite_master WHERE type = 'table'
                AND name NOT IN (
                    'sqlite_stat1', 'sqlite_stat2', 'sqlite_stat3', 'sqlite_stat4'
                )"""
            )
        }

    @staticmethod
    def _check_columns(connection: sqlite3.Connection) -> None:
        for table, expected in (
            ("peers", ["id", "public_key", "address", "state", "created_at"]),
            ("operations", [f.name for f in fields(OperationRecord)]),
            ("peer_psks", ["peer_id", "preparation_id", "status", "digest", "sealed"]),
            ("peer_usage", [f.name for f in fields(PeerUsage)] + ["sampled_at"]),
        ):
            columns = [
                row[1] for row in connection.execute(f"PRAGMA table_info({table})")
            ]
            if columns != expected:
                raise StorageError("Unrecognized peer storage schema")

    def _check_psks(self, connection: sqlite3.Connection, *, repair: bool) -> None:
        if connection.execute("SELECT 1 FROM peer_psks LIMIT 1").fetchone():
            cipher = load_cipher(self._master_path, repair=repair)
            for row in connection.execute(_KEY_QUERY):
                unseal(cipher, *row)

    @contextmanager
    def read_only(self) -> Generator[sqlite3.Connection]:
        """Observe committed pages (including WAL) without creating a database."""
        if not stat.S_ISREG(self.path.lstat().st_mode):
            raise StorageError(_MISSING_DATABASE)
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)) as db:
            db.execute("PRAGMA trusted_schema = OFF")
            db.execute("BEGIN")
            yield db

    def inspect(self) -> None:
        """Validate current storage without running initialization or migration."""
        if not self._has_marker():
            raise StorageError("Missing database initialization marker")
        with self.read_only() as db:
            if (
                self._tables(db)
                != {"metadata", "peers", "operations", "peer_psks", "peer_usage"}
                or db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type IN ('trigger', 'view')"
                ).fetchone()
            ):
                raise StorageError("Unrecognized peer storage schema")
            self._check_identity(db)
            self._check_columns(db)
            if db.execute("SELECT migrated FROM metadata").fetchone() != (1,):
                raise StorageError("Incomplete peer database migration")
            if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)] or (
                db.execute("PRAGMA foreign_key_check").fetchone()
            ):
                raise StorageError("Peer storage integrity check failed")
            self._check_psks(db, repair=False)

    def _check_identity(
        self, connection: sqlite3.Connection, version: int = SCHEMA_VERSION
    ) -> None:
        rows = connection.execute(
            "SELECT version, interface, server_address FROM metadata"
        ).fetchall()
        if len(rows) != 1 or tuple(rows[0]) != (
            version,
            self.interface,
            self.server_address,
        ):
            raise StorageError("Peer storage schema or network identity mismatch")

    @staticmethod
    def _quick_check(connection: sqlite3.Connection) -> None:
        if [row[0] for row in connection.execute("PRAGMA quick_check")] != ["ok"]:
            raise StorageError("Peer storage integrity check failed")

    @staticmethod
    def _insert_peer(
        connection: sqlite3.Connection,
        public_key: str,
        address: str,
        request_key: str | None,
        fingerprint: str | None,
    ) -> tuple[PeerRecord, OperationRecord]:
        now = time.time()
        peer = PeerRecord(str(uuid4()), public_key, address, "pending", now)
        operation = OperationRecord(
            str(uuid4()),
            peer.id,
            "create",
            "pending",
            public_key,
            address,
            None,
            now,
            request_key,
            fingerprint,
        )
        connection.execute(
            "INSERT INTO peers VALUES (?, ?, ?, ?, ?)",
            (peer.id, public_key, address, peer.state, now),
        )
        connection.execute(
            "INSERT INTO operations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                operation.id,
                peer.id,
                operation.kind,
                operation.status,
                public_key,
                address,
                None,
                now,
                request_key,
                fingerprint,
            ),
        )
        return peer, operation

    def peer_count(self) -> int:
        with self._connection() as connection:
            return int(connection.execute("SELECT count(*) FROM peers").fetchone()[0])

    def reserved_addresses(self) -> set[str]:
        with self._connection() as connection:
            return {row[0] for row in connection.execute("SELECT address FROM peers")}

    def is_address_reserved(self, address: str) -> bool:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT 1 FROM peers WHERE address = ?", (address,)
            ).fetchone()
            return row is not None

    def list_peers(
        self, limit: int | None = None, after: str | None = None
    ) -> list[PeerRecord]:
        size = -1 if limit is None else max(0, limit)
        with self._connection() as connection:
            if after is None:
                rows = connection.execute(
                    _PEER_QUERY + " ORDER BY p.id LIMIT ?", (size,)
                )
            else:
                rows = connection.execute(
                    _PEER_QUERY + " WHERE p.id > ? ORDER BY p.id LIMIT ?", (after, size)
                )
            return [PeerRecord(**dict(row)) for row in rows]

    @staticmethod
    def _get_peer(connection: sqlite3.Connection, peer_id: str) -> PeerRecord | None:
        row = connection.execute(_PEER_QUERY + " WHERE p.id = ?", (peer_id,)).fetchone()
        return None if row is None else PeerRecord(**dict(row))

    def get_peer(self, id: str) -> PeerRecord | None:
        with self._connection() as connection:
            return self._get_peer(connection, id)

    def usage_by_peer(self) -> dict[str, PeerUsage]:
        with self._connection() as connection:
            return {
                row["peer_id"]: PeerUsage(
                    row["peer_id"],
                    int(row["rx_bytes_total"]),
                    int(row["tx_bytes_total"]),
                    None if row["last_rx_bytes"] is None else int(row["last_rx_bytes"]),
                    None if row["last_tx_bytes"] is None else int(row["last_tx_bytes"]),
                    row["last_handshake_at"],
                    row["last_seen_at"],
                )
                for row in connection.execute("SELECT * FROM peer_usage")
            }

    def save_usage(self, changes: list[PeerUsage], sampled_at: float) -> None:
        """Checkpoint changed totals and baselines together under the service lock."""
        if not changes:
            return
        with self._connection(write=True) as connection:
            connection.executemany(
                "INSERT OR REPLACE INTO peer_usage VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    (
                        row.peer_id,
                        str(row.rx_bytes_total),
                        str(row.tx_bytes_total),
                        None if row.last_rx_bytes is None else str(row.last_rx_bytes),
                        None if row.last_tx_bytes is None else str(row.last_tx_bytes),
                        row.last_handshake_at,
                        row.last_seen_at,
                        sampled_at,
                    )
                    for row in changes
                ),
            )

    def mark_absent(self, peer_ids: list[str]) -> None:
        """Forget old counters before reinstalling peers absent from a fresh dump."""
        if not peer_ids:
            return
        now = time.time()
        with self._connection(write=True) as connection:
            connection.executemany(
                """UPDATE peer_usage SET last_rx_bytes = NULL, last_tx_bytes = NULL,
                   sampled_at = ? WHERE peer_id = ? AND last_rx_bytes IS NOT NULL""",
                ((now, peer_id) for peer_id in peer_ids),
            )

    def get_operation(self, id: str) -> OperationRecord | None:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM operations WHERE id = ?", (id,)
            ).fetchone()
            return None if row is None else OperationRecord(**dict(row))

    def pending_operations(self) -> list[OperationRecord]:
        with self._connection() as connection:
            return [
                OperationRecord(**dict(row))
                for row in connection.execute(
                    "SELECT * FROM operations WHERE status = 'pending' "
                    "ORDER BY created_at, id"
                )
            ]

    def find_request(self, key: str) -> OperationRecord | None:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM operations WHERE request_key = ?", (key,)
            ).fetchone()
            return None if row is None else OperationRecord(**dict(row))

    def create_peer(
        self,
        public_key: str,
        address: str,
        request_key: str | None = None,
        fingerprint: str | None = None,
        psk: str | None = None,
    ) -> tuple[PeerRecord, OperationRecord]:
        validate_key(public_key)
        address = client_address(address, self._server)
        with self._connection(write=True) as connection:
            # BEGIN IMMEDIATE keeps these reservations stable through both inserts.
            # Unrelated constraint failures remain storage errors.
            used_request, reserved_address, used_key = connection.execute(
                """SELECT
                    EXISTS(SELECT 1 FROM operations WHERE request_key = ?),
                    EXISTS(SELECT 1 FROM peers WHERE address = ?),
                    EXISTS(SELECT 1 FROM peers WHERE public_key = ?)""",
                (request_key, address, public_key),
            ).fetchone()
            if used_request:
                raise IdempotencyKeyMismatchError()
            if reserved_address:
                raise AddressAlreadyReservedError()
            if used_key:
                raise PublicKeyAlreadyExistsError()
            peer, operation = self._insert_peer(
                connection, public_key, address, request_key, fingerprint
            )
            if psk is not None:
                digest = self._insert_psk(connection, peer, psk, None)
                peer = replace(peer, psk_status="enabled", psk_digest=digest)
            return peer, operation

    def _insert_psk(
        self,
        connection: sqlite3.Connection,
        peer: PeerRecord,
        psk: str,
        preparation_id: UUID | None,
    ) -> bytes:
        existing = connection.execute(_KEY_QUERY + " LIMIT 1").fetchone()
        cipher = load_cipher(self._master_path, create=existing is None)
        if existing is not None:
            # Never mix keys if the master file was replaced while running.
            unseal(cipher, *existing)
        digest = psk_digest(psk)
        connection.execute(
            "INSERT INTO peer_psks VALUES (?, ?, ?, ?, ?)",
            (
                peer.id,
                str(preparation_id) if preparation_id else None,
                "prepared" if preparation_id else "enabled",
                digest,
                seal(cipher, peer.id, peer.public_key, psk),
            ),
        )
        return digest

    def peer_psks(self, peers: Iterable[PeerRecord]) -> dict[str, str]:
        """Return only authenticated keys for peers about to be installed."""
        required = {peer.id: peer for peer in peers if peer.psk_digest is not None}
        if not required:
            return {}
        cipher = load_cipher(self._master_path)
        verified: dict[str, str] = {}
        with self._connection() as connection:
            # Stay below the SQLite parameter limit even for a full /16 pool.
            for ids in batched(required, 900, strict=False):
                placeholders = ",".join("?" for _ in ids)
                rows = connection.execute(
                    _KEY_QUERY + f" WHERE k.peer_id IN ({placeholders})"
                    " AND k.status IN ('enabling', 'enabled')",
                    ids,
                )
                for row in rows:
                    peer = required[row["id"]]
                    if (
                        row["public_key"] != peer.public_key
                        or row["digest"] != peer.psk_digest
                    ):
                        continue
                    try:
                        verified[peer.id] = unseal(cipher, *row)
                    except StorageError:
                        # Isolate damage. peer_psk refuses to install this peer.
                        continue
        return verified

    def peer_psk(
        self, peer: PeerRecord, verified: dict[str, str] | None = None
    ) -> str | None:
        if peer.psk_digest is None:
            return None
        if verified is None:
            verified = self.peer_psks([peer])
        if peer.id not in verified:
            raise StorageError("Missing or unauthenticated desired PSK")
        return verified[peer.id]

    def prepare_psk(self, peer: PeerRecord, psk: str) -> UUID:
        preparation_id = uuid4()
        with self._connection(write=True) as connection:
            self._insert_psk(connection, peer, psk, preparation_id)
        return preparation_id

    def request_psk(self, peer_id: str, preparation_id: UUID | None) -> PeerRecord:
        """Persist the desired change first. An old activation cannot undo removal."""
        with self._connection(write=True) as connection:
            if preparation_id is not None:
                result = connection.execute(
                    "UPDATE peer_psks SET status = CASE WHEN status = 'prepared' "
                    "THEN 'enabling' ELSE status END WHERE peer_id = ? "
                    "AND preparation_id = ? AND status != 'disabling'",
                    (peer_id, str(preparation_id)),
                )
                if not result.rowcount:
                    raise PskPreparationMismatchError()
            else:
                connection.execute(
                    "DELETE FROM peer_psks WHERE peer_id = ? AND status = 'prepared'",
                    (peer_id,),
                )
                connection.execute(
                    "UPDATE peer_psks SET status = 'disabling' WHERE peer_id = ?",
                    (peer_id,),
                )
            # Read the desired state before commit so a failed read rolls back intent.
            peer = self._get_peer(connection, peer_id)
            if peer is None:
                raise NotFoundError("Peer not found")
            return peer

    def confirm_psk(self, peer: PeerRecord) -> PeerRecord:
        with self._connection(write=True) as connection:
            if peer.psk_status == "enabling":
                result = connection.execute(
                    "UPDATE peer_psks SET status = 'enabled' WHERE peer_id = ? "
                    "AND status = 'enabling' AND digest = ?",
                    (peer.id, peer.psk_digest),
                )
                confirmed = replace(peer, psk_status="enabled")
            else:
                result = connection.execute(
                    "DELETE FROM peer_psks WHERE peer_id = ? AND status = 'disabling'",
                    (peer.id,),
                )
                confirmed = replace(peer, psk_status=None)
            if not result.rowcount:
                raise StorageError("PSK change could not be confirmed")
            return confirmed

    def request_delete(self, peer_id: str) -> OperationRecord:
        with self._connection(write=True) as connection:
            row = connection.execute(
                "SELECT * FROM peers WHERE id = ?", (peer_id,)
            ).fetchone()
            if row is None:
                raise NotFoundError("Peer not found")
            peer = PeerRecord(**dict(row))
            if peer.state == "deleting":
                row = connection.execute(
                    "SELECT * FROM operations WHERE peer_id = ? "
                    "AND kind = 'delete' AND status = 'pending'",
                    (peer_id,),
                ).fetchone()
                if row is None:
                    raise StorageError("Deleting peer has no pending operation")
                return OperationRecord(**dict(row))
            connection.execute(
                "UPDATE operations SET status = 'cancelled', error = NULL "
                "WHERE peer_id = ? AND kind = 'create' AND status = 'pending'",
                (peer_id,),
            )
            operation = OperationRecord(
                str(uuid4()),
                peer_id,
                "delete",
                "pending",
                peer.public_key,
                peer.address,
                None,
                time.time(),
            )
            connection.execute(
                "INSERT INTO operations VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)",
                (
                    operation.id,
                    peer_id,
                    operation.kind,
                    operation.status,
                    peer.public_key,
                    peer.address,
                    None,
                    operation.created_at,
                ),
            )
            connection.execute(
                "UPDATE peers SET state = 'deleting' WHERE id = ?", (peer_id,)
            )
            return operation

    def complete_operation(self, id: str) -> None:
        with self._connection(write=True) as connection:
            row = connection.execute(
                "SELECT * FROM operations WHERE id = ?", (id,)
            ).fetchone()
            if row is None:
                raise NotFoundError("Operation not found")
            self._complete(connection, OperationRecord(**dict(row)))

    @staticmethod
    def _complete(connection: sqlite3.Connection, operation: OperationRecord) -> None:
        # A delete may already have cancelled the pending create.
        changed = connection.execute(
            "UPDATE operations SET status = 'complete', error = NULL "
            "WHERE id = ? AND status = 'pending'",
            (operation.id,),
        )
        if not changed.rowcount:
            return
        if operation.kind == "create":
            connection.execute(
                "UPDATE peers SET state = 'active' WHERE id = ? AND state = 'pending'",
                (operation.peer_id,),
            )
        else:
            connection.execute(
                "DELETE FROM peers WHERE id = ? AND state = 'deleting'",
                (operation.peer_id,),
            )

    def finish_reconciliation(
        self, completed: list[OperationRecord], failures: dict[str, str]
    ) -> None:
        """Commit outcomes from one kernel observation in a short transaction."""
        if not completed and not failures:
            return
        with self._connection(write=True) as connection:
            for operation in completed:
                self._complete(connection, operation)
            connection.executemany(
                "UPDATE operations SET error = ? WHERE id = ? AND status = 'pending'",
                ((code, op_id) for op_id, code in failures.items()),
            )

    def fail_operation(self, id: str, message: str) -> None:
        with self._connection(write=True) as connection:
            if (
                connection.execute(
                    "SELECT id FROM operations WHERE id = ?", (id,)
                ).fetchone()
                is None
            ):
                raise NotFoundError("Operation not found")
            connection.execute(
                "UPDATE operations SET error = ? WHERE id = ? AND status = 'pending'",
                (message, id),
            )

    def health_check(self) -> None:
        with self._connection() as connection:
            self._check_identity(connection)
            self._quick_check(connection)
            connection.execute("SELECT count(*) FROM peers").fetchone()

    def pending_count(self) -> int:
        with self._connection() as connection:
            return int(
                connection.execute(
                    """SELECT (SELECT count(*) FROM operations WHERE status = 'pending')
                        + (SELECT count(*) FROM peer_psks k JOIN peers p
                           ON p.id = k.peer_id WHERE p.state = 'active'
                           AND k.status IN ('enabling','disabling'))"""
                ).fetchone()[0]
            )
