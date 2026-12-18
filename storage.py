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
from dataclasses import astuple, dataclass, field, replace
from itertools import batched, starmap
from pathlib import Path
from typing import Literal, NamedTuple
from uuid import UUID, uuid4

import storage_schema as schema
from errors import (
    AccessChangePendingError,
    AddressAlreadyReservedError,
    ExternalIdAlreadyReservedError,
    IdempotencyKeyMismatchError,
    NotFoundError,
    PeerCreationPendingError,
    PeerDeletingError,
    PeerNotActiveError,
    PskChangePendingError,
    PskPreparationMismatchError,
    PublicKeyAlreadyExistsError,
    StorageError,
)
from keys import publish_private, validate_nonzero_key
from legacy import read_legacy
from networking import client_address, is_interface_name
from peer_metadata import PeerMetadata
from psk import load_cipher, psk_digest, seal, unseal
from storage_lock import StorageLock

# Keep the enum inline in PeerView's existing OpenAPI schema.
PeerState = Literal[
    "pending", "active", "deleting", "suspending", "suspended", "resuming"
]


@dataclass(frozen=True, slots=True)
class PeerRecord:
    id: str
    public_key: str
    address: str
    state: PeerState
    created_at: float
    psk_status: Literal["prepared", "enabling", "enabled", "disabling"] | None = None
    psk_digest: bytes | None = field(default=None, repr=False)
    name: str | None = None
    description: str | None = None
    external_id: str | None = None

    @property
    def psk_pending(self) -> bool:
        return self.psk_status in ("enabling", "disabling")

    @property
    def access_pending(self) -> bool:
        return self.state in ("suspending", "resuming")

    @property
    def wants_access(self) -> bool:
        return self.state in ("pending", "active", "resuming")

    def require_active(self) -> None:
        if self.state != "active":
            raise PeerNotActiveError()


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


@dataclass(frozen=True, slots=True)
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


class Inventory(NamedTuple):
    records: list[PeerRecord]
    pending: list[OperationRecord]


@dataclass(frozen=True, slots=True)
class PreviousRequest:
    operation: OperationRecord
    peer: PeerRecord | None


_NO_METADATA = PeerMetadata()

# Keep operator notes out of full-inventory telemetry and reconciliation reads.
_PUBLIC_STATE = "coalesce(p.access_state, p.state)"
_PSK_ENABLED = "k.status IN ('enabling','enabled')"
_PEER_COLUMNS = f"""SELECT p.id, p.public_key, p.address,
    {_PUBLIC_STATE}, p.created_at,
    k.status,
    CASE WHEN {_PSK_ENABLED} THEN k.digest END AS psk_digest"""
_PEER_FROM = " FROM peers p LEFT JOIN peer_psks k ON p.id = k.peer_id"
_INVENTORY_QUERY = _PEER_COLUMNS + _PEER_FROM
_PEER_QUERY = _PEER_COLUMNS + ", p.name, p.description, p.external_id" + _PEER_FROM

_KEY_QUERY = """SELECT p.id, p.public_key, k.sealed, k.digest
    FROM peer_psks k JOIN peers p ON p.id = k.peer_id"""

_FAIL_OPERATION = """UPDATE operations SET error = ?
    WHERE id = ? AND status = 'pending'"""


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

    def _require_marker(self) -> None:
        if not self._has_marker():
            raise StorageError("Missing database initialization marker")

    def _secure_database(self, *, create: bool) -> None:
        """Restrict permissions before SQLite writes; never replace a lost store."""
        flags = os.O_RDWR | os.O_NOFOLLOW
        if create:
            flags |= os.O_CREAT
        try:
            fd = os.open(self.path, flags, 0o600)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or (not create and not info.st_size):
                    raise StorageError(schema.MISSING_DATABASE)
                if stat.S_IMODE(info.st_mode) != 0o600:
                    os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
        except OSError as exc:
            if not create and isinstance(exc, FileNotFoundError):
                raise StorageError(schema.MISSING_DATABASE) from None
            raise StorageError("Cannot restrict peer storage permissions") from exc

    @contextmanager
    def _connection(self, *, write: bool = False) -> Generator[sqlite3.Connection]:
        try:
            with closing(
                sqlite3.connect(
                    self.path.as_uri() + "?mode=rw",
                    uri=True,
                    timeout=self.lock_timeout,
                    isolation_level=None,
                )
            ) as connection:
                connection.execute("PRAGMA trusted_schema = OFF")
                if write:
                    connection.execute("PRAGMA synchronous = FULL")
                    connection.execute("PRAGMA foreign_keys = ON")
                    connection.execute("BEGIN IMMEDIATE")
                else:
                    connection.execute("BEGIN")
                yield connection
                # Closing rolls back uncommitted writes even if COMMIT fails.
                if write:
                    connection.commit()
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
            if schema.upgrade(
                connection, self.interface, self.server_address, initialized=initialized
            ):
                for public_key, address in read_legacy(self.legacy_path, self._server):
                    self._insert_peer(connection, public_key, address, None, None)
                connection.execute("UPDATE metadata SET migrated = 1")
            self._check_inventory(connection, repair=True)

    def _check_inventory(self, connection: sqlite3.Connection, *, repair: bool) -> None:
        schema.check_inventory(connection, self._server)
        if connection.execute("SELECT 1 FROM peer_psks LIMIT 1").fetchone():
            cipher = load_cipher(self._master_path, repair=repair)
            for row in connection.execute(_KEY_QUERY):
                unseal(cipher, *row)

    @contextmanager
    def read_only(self) -> Generator[sqlite3.Connection]:
        """Observe committed pages (including WAL) without creating a database."""
        if not stat.S_ISREG(self.path.lstat().st_mode):
            raise StorageError(schema.MISSING_DATABASE)
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)) as db:
            db.execute("PRAGMA trusted_schema = OFF")
            db.execute("BEGIN")
            yield db

    def inspect(self) -> None:
        """Validate current storage without running initialization or migration."""
        self._require_marker()
        with self.read_only() as db:
            schema.inspect_schema(db, self.interface, self.server_address)
            self._check_inventory(db, repair=False)

    @staticmethod
    def _insert_operation(
        connection: sqlite3.Connection, operation: OperationRecord
    ) -> None:
        connection.execute(
            "INSERT INTO operations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            astuple(operation),
        )

    @classmethod
    def _insert_peer(
        cls,
        connection: sqlite3.Connection,
        public_key: str,
        address: str,
        request_key: str | None,
        fingerprint: str | None,
        metadata: PeerMetadata = _NO_METADATA,
    ) -> tuple[PeerRecord, OperationRecord]:
        now = time.time()
        peer = PeerRecord(
            str(uuid4()),
            public_key,
            address,
            "pending",
            now,
            name=metadata.name,
            description=metadata.description,
            external_id=metadata.external_id,
        )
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
            """INSERT INTO peers (id, public_key, address, state, created_at,
                                  name, description, external_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                peer.id,
                public_key,
                address,
                peer.state,
                now,
                peer.name,
                peer.description,
                peer.external_id,
            ),
        )
        cls._insert_operation(connection, operation)
        return peer, operation

    def peer_count(self) -> int:
        with self._connection() as connection:
            return int(connection.execute("SELECT count(*) FROM peers").fetchone()[0])

    def is_address_reserved(self, address: str) -> bool:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT 1 FROM peers WHERE address = ?", (address,)
            ).fetchone()
            return row is not None

    def list_peers(
        self,
        limit: int | None = None,
        after: str | None = None,
        *,
        name: str | None = None,
        external_id: str | None = None,
        address: str | None = None,
        state: PeerState | None = None,
        psk_enabled: bool | None = None,
    ) -> list[PeerRecord]:
        size = -1 if limit is None else max(0, limit)
        predicates = []
        values: list[str | int] = []
        for condition, value in (
            ("p.id > ?", after),
            ("p.external_id = ?", external_id),
            ("p.address = ?", address),
            (f"{_PUBLIC_STATE} = ?", state),
            (f"coalesce({_PSK_ENABLED}, 0) = ?", psk_enabled),
        ):
            if value is not None:
                predicates.append(condition)
                values.append(value)
        with self._connection() as connection:
            if name is not None:
                # SQLite lower() only folds ASCII. instr treats wildcards literally.
                connection.create_function(
                    "casefold", 1, str.casefold, deterministic=True
                )
                predicates.append("instr(casefold(coalesce(p.name, '')), ?) > 0")
                values.append(name.casefold())
            where = " WHERE " + " AND ".join(predicates) if predicates else ""
            rows = connection.execute(
                _PEER_QUERY + where + " ORDER BY p.id LIMIT ?", (*values, size)
            )
            return list(starmap(PeerRecord, rows))

    @staticmethod
    def _get_peer(connection: sqlite3.Connection, peer_id: str) -> PeerRecord | None:
        row = connection.execute(_PEER_QUERY + " WHERE p.id = ?", (peer_id,)).fetchone()
        return None if row is None else PeerRecord(*row)

    @classmethod
    def _require_peer(cls, db: sqlite3.Connection, peer_id: str) -> PeerRecord:
        peer = cls._get_peer(db, peer_id)
        if peer is None:
            raise NotFoundError("Peer not found")
        return peer

    @classmethod
    def _editable_peer(cls, db: sqlite3.Connection, peer_id: str) -> PeerRecord:
        peer = cls._require_peer(db, peer_id)
        if peer.state == "deleting":
            raise PeerDeletingError()
        return peer

    def get_peer(self, id: str) -> PeerRecord | None:
        with self._connection() as connection:
            return self._get_peer(connection, id)

    def peer_exists(self, peer_id: str) -> bool:
        with self._connection() as db:
            return (
                db.execute("SELECT 1 FROM peers WHERE id = ?", (peer_id,)).fetchone()
                is not None
            )

    @staticmethod
    def _usage_by_peer(db: sqlite3.Connection) -> dict[str, PeerUsage]:
        rows = db.execute(
            """SELECT peer_id, rx_bytes_total, tx_bytes_total, last_rx_bytes,
                      last_tx_bytes, last_handshake_at, last_seen_at FROM peer_usage"""
        )
        return {
            peer_id: PeerUsage(
                peer_id,
                int(rx),
                int(tx),
                None if last_rx is None else int(last_rx),
                None if last_tx is None else int(last_tx),
                handshake,
                seen,
            )
            for peer_id, rx, tx, last_rx, last_tx, handshake, seen in rows
        }

    def accounting_state(
        self,
    ) -> tuple[tuple[PeerRecord, ...], int, dict[str, PeerUsage]]:
        """Read one committed inventory and its baselines without sorting all UUIDs."""
        with self._connection() as db:
            records = tuple(starmap(PeerRecord, db.execute(_INVENTORY_QUERY)))
            return records, self._pending_count(db), self._usage_by_peer(db)

    def save_usage(self, changes: list[PeerUsage], sampled_at: float) -> None:
        """Checkpoint changed totals and baselines together under the service lock."""
        if not changes:
            return
        with self._connection(write=True) as connection:
            connection.executemany(
                """INSERT INTO peer_usage VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(peer_id) DO UPDATE SET
                       rx_bytes_total = excluded.rx_bytes_total,
                       tx_bytes_total = excluded.tx_bytes_total,
                       last_rx_bytes = excluded.last_rx_bytes,
                       last_tx_bytes = excluded.last_tx_bytes,
                       last_handshake_at = excluded.last_handshake_at,
                       last_seen_at = excluded.last_seen_at,
                       sampled_at = excluded.sampled_at""",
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
        with self._connection(write=True) as connection:
            self._clear_baselines(connection, peer_ids)

    @staticmethod
    def _clear_baselines(db: sqlite3.Connection, peer_ids: Iterable[str]) -> None:
        now = time.time()
        db.executemany(
            """UPDATE peer_usage SET last_rx_bytes = NULL, last_tx_bytes = NULL,
               sampled_at = ? WHERE peer_id = ? AND last_rx_bytes IS NOT NULL""",
            ((now, peer_id) for peer_id in peer_ids),
        )

    @staticmethod
    def _get_operation(
        db: sqlite3.Connection, operation_id: str
    ) -> OperationRecord | None:
        row = db.execute(
            "SELECT * FROM operations WHERE id = ?", (operation_id,)
        ).fetchone()
        return None if row is None else OperationRecord(*row)

    def get_operation(self, id: str) -> OperationRecord | None:
        with self._connection() as db:
            return self._get_operation(db, id)

    @staticmethod
    def _pending_operations(db: sqlite3.Connection) -> list[OperationRecord]:
        return [
            OperationRecord(*row)
            for row in db.execute(
                "SELECT * FROM operations WHERE status = 'pending' "
                "ORDER BY created_at, id"
            )
        ]

    def pending_operations(self) -> list[OperationRecord]:
        with self._connection() as db:
            return self._pending_operations(db)

    @classmethod
    def _inventory(cls, db: sqlite3.Connection) -> Inventory:
        rows = db.execute(_INVENTORY_QUERY + " WHERE p.state != 'deleting'")
        return Inventory(list(starmap(PeerRecord, rows)), cls._pending_operations(db))

    def reconciliation_state(self) -> Inventory:
        """Release the read transaction before executing any kernel commands."""
        with self._connection() as db:
            return self._inventory(db)

    @staticmethod
    def _find_request(db: sqlite3.Connection, key: str) -> OperationRecord | None:
        row = db.execute(
            "SELECT * FROM operations WHERE request_key = ?", (key,)
        ).fetchone()
        return None if row is None else OperationRecord(*row)

    def find_request(self, key: str) -> OperationRecord | None:
        with self._connection() as db:
            return self._find_request(db, key)

    @staticmethod
    def _check_external_id(db: sqlite3.Connection, external_id: str | None) -> None:
        if (
            external_id is not None
            and db.execute(
                "SELECT 1 FROM peers WHERE external_id = ?", (external_id,)
            ).fetchone()
        ):
            raise ExternalIdAlreadyReservedError()

    def creation_state(
        self, key: str, external_id: str | None
    ) -> PreviousRequest | Inventory:
        """Read just the replay or the new allocation inputs in one transaction."""
        with self._connection() as db:
            previous = self._find_request(db, key)
            if previous is not None:
                return PreviousRequest(previous, self._get_peer(db, previous.peer_id))
            # Reject duplicates before allocation; create rechecks at reservation.
            self._check_external_id(db, external_id)
            return self._inventory(db)

    def create_peer(
        self,
        public_key: str,
        address: str,
        request_key: str | None = None,
        fingerprint: str | None = None,
        psk: str | None = None,
        *,
        metadata: PeerMetadata = _NO_METADATA,
    ) -> tuple[PeerRecord, OperationRecord]:
        validate_nonzero_key(public_key)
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
            self._check_external_id(connection, metadata.external_id)
            peer, operation = self._insert_peer(
                connection, public_key, address, request_key, fingerprint, metadata
            )
            if psk is not None:
                digest = self._insert_psk(connection, peer, psk, None)
                peer = replace(peer, psk_status="enabled", psk_digest=digest)
            return peer, operation

    def update_metadata(self, peer_id: str, patch: PeerMetadata) -> PeerRecord:
        changes = patch.model_dump(exclude_unset=True)
        with self._connection(write=True) as db:
            peer = self._editable_peer(db, peer_id)
            updated = replace(
                peer,
                name=changes.get("name", peer.name),
                description=changes.get("description", peer.description),
                external_id=changes.get("external_id", peer.external_id),
            )
            if updated.external_id != peer.external_id:
                self._check_external_id(db, updated.external_id)
            db.execute(
                """UPDATE peers SET name = ?, description = ?, external_id = ?
                   WHERE id = ?""",
                (updated.name, updated.description, updated.external_id, peer_id),
            )
            return updated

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
                for peer_id, public_key, sealed, digest in rows:
                    peer = required[peer_id]
                    if public_key != peer.public_key or digest != peer.psk_digest:
                        continue
                    try:
                        verified[peer.id] = unseal(
                            cipher, peer_id, public_key, sealed, digest
                        )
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
            self._require_peer(connection, peer_id).require_active()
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
            return self._require_peer(connection, peer_id)

    def confirm_psk(self, peer: PeerRecord) -> PeerRecord:
        self.confirm_psks([peer])
        return replace(
            peer, psk_status="enabled" if peer.psk_status == "enabling" else None
        )

    def confirm_psks(self, peers: list[PeerRecord]) -> None:
        """Commit verified changes together; a stale transition stays pending."""
        if not peers:
            return
        failed = False
        with self._connection(write=True) as connection:
            for peer in peers:
                try:
                    if peer.psk_status == "enabling":
                        result = connection.execute(
                            "UPDATE peer_psks SET status = 'enabled' WHERE peer_id = ? "
                            "AND status = 'enabling' AND digest = ?",
                            (peer.id, peer.psk_digest),
                        )
                    else:
                        result = connection.execute(
                            "DELETE FROM peer_psks WHERE peer_id = ? "
                            "AND status = 'disabling'",
                            (peer.id,),
                        )
                    if not result.rowcount:
                        failed = True
                except sqlite3.IntegrityError:
                    # ABORT affects one statement; ROLLBACK ends the transaction.
                    if not connection.in_transaction:
                        raise
                    failed = True
        if failed:
            raise StorageError("PSK change could not be confirmed")

    def request_access(self, peer_id: str, *, suspend: bool) -> PeerRecord:
        """Serialize with deletion and PSK changes; retries keep the same intent."""
        with self._connection(write=True) as db:
            peer = self._editable_peer(db, peer_id)
            if peer.state == "pending":
                raise PeerCreationPendingError()
            if peer.psk_pending:
                raise PskChangePendingError()
            target = "suspended" if suspend else "active"
            state = "suspending" if suspend else "resuming"
            if peer.state in (target, state):
                return peer
            if peer.access_pending:
                raise AccessChangePendingError()
            db.execute(
                "UPDATE peers SET access_state = ? WHERE id = ?", (state, peer_id)
            )
            return replace(peer, state=state)

    def confirm_access(self, peers: list[PeerRecord]) -> None:
        """Confirm only the transition observed, never a later intent or deletion."""
        if not peers:
            return
        with self._connection(write=True) as db:
            changed = db.executemany(
                """UPDATE peers SET access_state =
                       CASE WHEN access_state = 'suspending' THEN 'suspended' END
                   WHERE id = ? AND access_state = ?
                     AND access_state IN ('suspending','resuming')""",
                ((peer.id, peer.state) for peer in peers),
            )
            if changed.rowcount != len(peers):
                raise StorageError("Access change could not be confirmed")
            self._clear_baselines(db, (p.id for p in peers if p.state == "suspending"))

    def request_delete(self, peer_id: str) -> OperationRecord:
        with self._connection(write=True) as connection:
            peer = self._require_peer(connection, peer_id)
            if peer.state == "deleting":
                row = connection.execute(
                    "SELECT * FROM operations WHERE peer_id = ? "
                    "AND kind = 'delete' AND status = 'pending'",
                    (peer_id,),
                ).fetchone()
                if row is None:
                    raise StorageError("Deleting peer has no pending operation")
                return OperationRecord(*row)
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
            self._insert_operation(connection, operation)
            connection.execute(
                "UPDATE peers SET state = 'deleting', access_state = NULL WHERE id = ?",
                (peer_id,),
            )
            return operation

    def complete_operation(self, id: str) -> None:
        with self._connection(write=True) as connection:
            operation = self._get_operation(connection, id)
            if operation is None:
                raise NotFoundError("Operation not found")
            self._complete(connection, operation)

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
        reservation = (operation.peer_id, operation.public_key, operation.address)
        if operation.kind == "create":
            result = connection.execute(
                "UPDATE peers SET state = 'active' WHERE state = 'pending' "
                "AND id = ? AND public_key = ? AND address = ?",
                reservation,
            )
        else:
            result = connection.execute(
                "DELETE FROM peers WHERE state = 'deleting' "
                "AND id = ? AND public_key = ? AND address = ?",
                reservation,
            )
        if not result.rowcount:
            raise StorageError("Operation no longer matches its peer reservation")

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
                _FAIL_OPERATION,
                ((code, op_id) for op_id, code in failures.items()),
            )

    def fail_operation(self, id: str, message: str) -> None:
        with self._connection(write=True) as connection:
            changed = connection.execute(_FAIL_OPERATION, (message, id))
            if not changed.rowcount and self._get_operation(connection, id) is None:
                raise NotFoundError("Operation not found")

    def health_check(self) -> tuple[PeerRecord, ...] | None:
        """Return the inventory to verify, or None while changes are pending."""
        self._require_marker()
        with self._connection() as db:
            if not schema.check_identity(db, self.interface, self.server_address):
                raise StorageError("Incomplete peer database migration")
            schema.quick_check(db)
            if self._pending_count(db):
                return None
            # Authenticate the master without decrypting the entire inventory.
            existing = db.execute(_KEY_QUERY + " LIMIT 1").fetchone()
            if existing is not None:
                unseal(load_cipher(self._master_path, repair=False), *existing)
            return tuple(starmap(PeerRecord, db.execute(_INVENTORY_QUERY)))

    @staticmethod
    def _pending_count(db: sqlite3.Connection) -> int:
        return int(
            db.execute(
                """SELECT (SELECT count(*) FROM operations WHERE status = 'pending')
                    + (SELECT count(*) FROM peers
                       WHERE access_state IN ('suspending','resuming'))
                    + (SELECT count(*) FROM peer_psks k JOIN peers p
                       ON p.id = k.peer_id WHERE p.state = 'active'
                       AND k.status IN ('enabling','disabling'))"""
            ).fetchone()[0]
        )

    def pending_count(self) -> int:
        with self._connection() as db:
            return self._pending_count(db)

    def monitoring_state(self) -> tuple[int, frozenset[str]]:
        """Read pending work and confirmed holds in one SQLite snapshot."""
        with self._connection() as db:
            rows = db.execute(
                "SELECT public_key FROM peers WHERE access_state = 'suspended'"
            )
            return self._pending_count(db), frozenset(row[0] for row in rows)
