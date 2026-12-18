"""SQLite schema upgrades and read-only checks shared by startup and recovery."""

import sqlite3
from ipaddress import IPv4Interface
from math import isfinite
from uuid import UUID

from counters import uint64, unsigned
from errors import StorageError
from keys import validate_nonzero_key
from networking import client_address
from peer_metadata import PeerMetadata

SCHEMA_VERSION = 6
MISSING_DATABASE = "Peer database missing or empty; restore a complete backup"
_UNRECOGNIZED = "Unrecognized peer storage schema"

_V1 = (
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

_EXTERNAL_ID_INDEX = (
    "CREATE UNIQUE INDEX peer_external_id ON peers(external_id) "
    "WHERE external_id IS NOT NULL"
)

_COLUMNS = {
    "metadata": "singleton version interface server_address migrated",
    "peers": "id public_key address state created_at",
    "operations": (
        "id peer_id kind status public_key address error created_at "
        "request_key fingerprint"
    ),
    "peer_psks": "peer_id preparation_id status digest sealed",
    "peer_usage": (
        "peer_id rx_bytes_total tx_bytes_total last_rx_bytes last_tx_bytes "
        "last_handshake_at last_seen_at sampled_at"
    ),
}
_V4_PEER_COLUMNS = (_COLUMNS["peers"] + " name description external_id").split()
_V5_PEER_COLUMNS = [*_V4_PEER_COLUMNS, "access_state"]
_V6_PEER_COLUMNS = [*_V5_PEER_COLUMNS, "dns"]


def _version(db: sqlite3.Connection) -> int:
    if db.execute(
        "SELECT 1 FROM sqlite_master WHERE type IN ('trigger', 'view')"
    ).fetchone():
        raise StorageError(_UNRECOGNIZED)
    tables = {
        row[0]
        for row in db.execute(
            """SELECT name FROM sqlite_master WHERE type = 'table'
            AND name NOT IN (
                'sqlite_stat1', 'sqlite_stat2', 'sqlite_stat3', 'sqlite_stat4'
            )"""
        )
    }
    v1 = {"metadata", "peers", "operations"}
    v2 = v1 | {"peer_psks"}
    try:
        version = (set(), v1, v2, set(_COLUMNS)).index(tables)
    except ValueError:
        raise StorageError(_UNRECOGNIZED) from None
    for table in tables:
        columns = [row[1] for row in db.execute(f"PRAGMA table_xinfo({table})")]
        # Versions 3–6 have the same tables. A partial upgrade is invalid.
        if (
            table == "peers"
            and version == 3
            and columns in (_V4_PEER_COLUMNS, _V5_PEER_COLUMNS, _V6_PEER_COLUMNS)
        ):
            index = db.execute(
                """SELECT sql FROM sqlite_master
                   WHERE type='index' AND name='peer_external_id'"""
            ).fetchone()
            if index != (_EXTERNAL_ID_INDEX,):
                raise StorageError(_UNRECOGNIZED)
            version = (_V4_PEER_COLUMNS, _V5_PEER_COLUMNS, _V6_PEER_COLUMNS).index(
                columns
            ) + 4
        elif columns != _COLUMNS[table].split():
            raise StorageError(_UNRECOGNIZED)
    return version


def check_identity(
    db: sqlite3.Connection, interface: str, address: str, version: int = SCHEMA_VERSION
) -> bool:
    """Check the binding before trusting the legacy migration flag."""
    rows = db.execute(
        "SELECT singleton, version, interface, server_address, migrated FROM metadata"
    ).fetchmany(2)
    if (
        len(rows) != 1
        or rows[0][:4] != (1, version, interface, address)
        or rows[0][4] not in (0, 1)
    ):
        raise StorageError("Peer storage schema or network identity mismatch")
    return bool(rows[0][4])


def quick_check(db: sqlite3.Connection) -> None:
    if [row[0] for row in db.execute("PRAGMA quick_check")] != ["ok"]:
        raise StorageError("Peer storage integrity check failed")


def upgrade(
    db: sqlite3.Connection, interface: str, address: str, *, initialized: bool
) -> bool:
    """Upgrade in the caller's transaction; return whether legacy import is due."""
    version = _version(db)
    if not version:
        if initialized:
            raise StorageError(MISSING_DATABASE)
        for statement in _V1:
            db.execute(statement)
        db.execute("INSERT INTO metadata VALUES (1, 1, ?, ?, 0)", (interface, address))
        version = 1
    migrated = check_identity(db, interface, address, version)
    quick_check(db)
    if version == 1:
        db.execute(_PSK_SCHEMA)
    if version < 3:
        db.execute(_USAGE_SCHEMA)
    if version < 4:
        db.execute("ALTER TABLE peers ADD COLUMN name TEXT")
        db.execute("ALTER TABLE peers ADD COLUMN description TEXT")
        db.execute("ALTER TABLE peers ADD COLUMN external_id TEXT")
        db.execute(_EXTERNAL_ID_INDEX)
    if version < 5:
        # Only completed creations can carry a hold. NULL keeps normal access.
        db.execute(
            """ALTER TABLE peers ADD COLUMN access_state TEXT
               CHECK(access_state IS NULL OR (state = 'active' AND
                     access_state IN ('suspending','suspended','resuming')))"""
        )
    if version < 6:
        db.execute("ALTER TABLE peers ADD COLUMN dns TEXT")
        db.execute("UPDATE metadata SET version = ?", (SCHEMA_VERSION,))
    db.execute(
        """CREATE INDEX IF NOT EXISTS peer_access ON peers(access_state)
           WHERE access_state IS NOT NULL"""
    )
    # A state filter can seek straight to the next UUID in that public state.
    db.execute(
        """CREATE INDEX IF NOT EXISTS peer_state_id
           ON peers(coalesce(access_state, state), id)"""
    )
    db.execute(_PSK_TRANSITION_INDEX)
    if migrated:
        return False
    if db.execute(
        "SELECT 1 FROM peers UNION ALL SELECT 1 FROM operations LIMIT 1"
    ).fetchone():
        raise StorageError("Untracked inventory cannot be migrated safely")
    if initialized:
        raise StorageError(
            "Peer database migration flag reset; restore a complete backup"
        )
    return True


def inspect_schema(db: sqlite3.Connection, interface: str, address: str) -> None:
    """Backups must already be complete and at the current schema version."""
    if _version(db) != SCHEMA_VERSION:
        raise StorageError(_UNRECOGNIZED)
    if not check_identity(db, interface, address):
        raise StorageError("Incomplete peer database migration")
    if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise StorageError("Peer storage integrity check failed")


def _check_uuid(value: str) -> None:
    if str(UUID(value)) != value:
        raise ValueError


def _check_timestamp(value: float) -> None:
    if not isfinite(value) or value < 0:
        raise ValueError


def _check_peers(db: sqlite3.Connection, server: IPv4Interface) -> None:
    reservations = {}
    if db.execute(
        """SELECT 1 FROM peers p LEFT JOIN peer_psks k ON k.peer_id = p.id
           WHERE p.access_state IS NOT NULL AND (
               p.state != 'active' OR k.status IN ('enabling','disabling') OR
               p.access_state NOT IN ('suspending','suspended','resuming')
           ) LIMIT 1"""
    ).fetchone():
        raise StorageError("Invalid stored access transition")
    peers = db.execute(
        """SELECT id, public_key, address, state, created_at,
                  name, description, external_id, dns FROM peers"""
    )
    for row in peers:
        (
            peer_id,
            key,
            address,
            state,
            created_at,
            name,
            description,
            external_id,
            dns,
        ) = row
        _check_uuid(peer_id)
        _check_timestamp(created_at)
        validate_nonzero_key(key)
        if client_address(address, server) != address:
            raise ValueError
        metadata = PeerMetadata(
            name=name, description=description, external_id=external_id, dns=dns
        )
        if (name, description, external_id, dns) != (
            metadata.name,
            metadata.description,
            metadata.external_id,
            metadata.dns,
        ):
            raise ValueError
        if state != "active":
            reservations[peer_id] = (state, key, address)

    # Only pending operations require a live reservation. Completed and cancelled
    # operations outlive it, even after the key and address have been reused.
    states = {"create": "pending", "delete": "deleting"}
    pending = db.execute(
        """SELECT id, peer_id, kind, public_key, address, created_at
           FROM operations WHERE status = 'pending'"""
    )
    for op_id, peer_id, kind, key, address, created_at in pending:
        _check_uuid(op_id)
        _check_timestamp(created_at)
        if reservations.pop(peer_id, None) != (states.get(kind), key, address):
            raise StorageError("Inconsistent pending peer operations")
    if reservations:
        raise StorageError("Missing pending peer operations")


def _check_psks(db: sqlite3.Connection) -> None:
    valid_states = ("prepared", "enabling", "enabled", "disabling")
    rows = db.execute(
        """SELECT p.state, k.status, k.preparation_id FROM peer_psks k
           LEFT JOIN peers p ON p.id = k.peer_id"""
    )
    for state, status, preparation in rows:
        if state is None or status not in valid_states:
            raise ValueError
        # Only the PSK issued at creation can exist before the peer is active.
        if state == "pending" and (status != "enabled" or preparation is not None):
            raise ValueError
        if preparation is not None:
            _check_uuid(preparation)
        elif status in ("prepared", "enabling"):
            raise ValueError


def _check_usage(db: sqlite3.Connection) -> None:
    rows = db.execute(
        """SELECT p.id, rx_bytes_total, tx_bytes_total, last_rx_bytes,
                  last_tx_bytes, last_handshake_at, last_seen_at, sampled_at
           FROM peer_usage u LEFT JOIN peers p ON p.id = u.peer_id"""
    )
    for peer_id, rx, tx, last_rx, last_tx, handshake, seen, sampled in rows:
        if peer_id is None or (last_rx is None) != (last_tx is None):
            raise ValueError
        for total, baseline in ((rx, last_rx), (tx, last_tx)):
            count = unsigned(total)
            if baseline is not None and uint64(baseline) > count:
                raise ValueError
        _check_timestamp(sampled)
        if seen is not None:
            _check_timestamp(seen)
        if handshake is not None and (
            not isinstance(handshake, int)
            or handshake <= 0
            or seen is None
            or seen < handshake
        ):
            raise ValueError


def check_inventory(db: sqlite3.Connection, server: IPv4Interface) -> None:
    """Read-only SQLite integrity checks may skip CHECK constraints."""
    # Both child tables use LEFT JOIN to catch orphans and NULL peer IDs.
    # SQLite allows NULL in a TEXT PRIMARY KEY even with a foreign key.
    try:
        _check_peers(db, server)
        _check_psks(db)
        _check_usage(db)
    except AttributeError, TypeError, ValueError:
        raise StorageError("Invalid stored peer inventory") from None
