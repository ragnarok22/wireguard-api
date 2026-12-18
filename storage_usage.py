"""Per-peer counter checkpoints within the caller's SQLite transaction."""

import sqlite3
import time
from collections.abc import Iterable
from dataclasses import dataclass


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


def read_usage(db: sqlite3.Connection) -> dict[str, PeerUsage]:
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


def write_usage(
    db: sqlite3.Connection, changes: Iterable[PeerUsage], sampled_at: float
) -> None:
    # SQLite integers are signed. Store unsigned counters as decimal strings.
    db.executemany(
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


def clear_baselines(db: sqlite3.Connection, peer_ids: Iterable[str]) -> None:
    now = time.time()
    db.executemany(
        """UPDATE peer_usage SET last_rx_bytes = NULL, last_tx_bytes = NULL,
           sampled_at = ? WHERE peer_id = ? AND last_rx_bytes IS NOT NULL""",
        ((now, peer_id) for peer_id in peer_ids),
    )
