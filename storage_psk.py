"""Authenticated PSK storage and transitions within the caller's transaction."""

import sqlite3
from itertools import batched
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import UUID

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from errors import PskPreparationMismatchError, StorageError
from psk import load_cipher, psk_digest, seal, unseal

if TYPE_CHECKING:
    from storage import PeerRecord


_KEY_QUERY = """SELECT p.id, p.public_key, k.sealed, k.digest
    FROM peer_psks k JOIN peers p ON p.id = k.peer_id"""


def authenticate(
    db: sqlite3.Connection, master: Path, *, repair: bool, full: bool = False
) -> AESGCM | None:
    """Verify the master against one key, or every key at startup and inspection."""
    cipher = None
    for row in db.execute(_KEY_QUERY if full else _KEY_QUERY + " LIMIT 1"):
        if cipher is None:
            cipher = load_cipher(master, repair=repair)
        unseal(cipher, *row)
    return cipher


def insert(
    db: sqlite3.Connection,
    master: Path,
    peer: PeerRecord,
    psk: str,
    preparation_id: UUID | None = None,
) -> bytes:
    # Never mix keys if the master file was replaced while running.
    cipher = authenticate(db, master, repair=True)
    if cipher is None:
        cipher = load_cipher(master, create=True)
    digest = psk_digest(psk)
    db.execute(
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


def read_verified(
    db: sqlite3.Connection, master: Path, required: dict[str, PeerRecord]
) -> dict[str, str]:
    cipher = load_cipher(master)
    verified: dict[str, str] = {}
    # Stay below the SQLite parameter limit even for a full /16 pool.
    for ids in batched(required, 900, strict=False):
        placeholders = ",".join("?" for _ in ids)
        rows = db.execute(
            _KEY_QUERY + f" WHERE k.peer_id IN ({placeholders})"
            " AND k.status IN ('enabling', 'enabled')",
            ids,
        )
        for peer_id, public_key, sealed, digest in rows:
            peer = required[peer_id]
            if public_key != peer.public_key or digest != peer.psk_digest:
                continue
            try:
                verified[peer.id] = unseal(cipher, peer_id, public_key, sealed, digest)
            except StorageError:
                # Isolate damage. Store.peer_psk refuses to install this peer.
                continue
    return verified


def request(db: sqlite3.Connection, peer_id: str, preparation_id: UUID | None) -> None:
    """An old activation cannot undo removal."""
    if preparation_id is not None:
        result = db.execute(
            "UPDATE peer_psks SET status = CASE WHEN status = 'prepared' "
            "THEN 'enabling' ELSE status END WHERE peer_id = ? "
            "AND preparation_id = ? AND status != 'disabling'",
            (peer_id, str(preparation_id)),
        )
        if not result.rowcount:
            raise PskPreparationMismatchError()
    else:
        db.execute(
            "DELETE FROM peer_psks WHERE peer_id = ? AND status = 'prepared'",
            (peer_id,),
        )
        db.execute(
            "UPDATE peer_psks SET status = 'disabling' WHERE peer_id = ?", (peer_id,)
        )


def confirm(db: sqlite3.Connection, peers: list[PeerRecord]) -> bool:
    """Report partial failure so the caller can commit independent confirmations."""
    success = True
    for peer in peers:
        try:
            if peer.psk_status == "enabling":
                result = db.execute(
                    "UPDATE peer_psks SET status = 'enabled' WHERE peer_id = ? "
                    "AND status = 'enabling' AND digest = ?",
                    (peer.id, peer.psk_digest),
                )
            else:
                result = db.execute(
                    "DELETE FROM peer_psks WHERE peer_id = ? AND status = 'disabling'",
                    (peer.id,),
                )
            if not result.rowcount:
                success = False
        except sqlite3.IntegrityError:
            # ABORT affects one statement; ROLLBACK ends the transaction.
            if not db.in_transaction:
                raise
            success = False
    return success
