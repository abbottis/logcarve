"""Configurable UTC event retention for owned import data (T3).

Retention deletes normalized request events older than the cutoff
``now - days`` (event timestamps are UTC). It affects only LogCarve's
own ``requests`` rows: source logs are never touched, import reports
are kept for audit, and restored backups must have retention reapplied
before serving. Deleting rows that a fingerprint still references is
expected: a later replay re-inserts them as new rows.
"""

import sqlite3
from datetime import datetime, timedelta


def retention_cutoff_utc(days: int, *, now: datetime) -> str:
    """ISO cutoff; events strictly older than this are eligible for deletion."""
    if days < 1:
        raise ValueError("retention days must be at least 1")
    return (now - timedelta(days=days)).isoformat()


def _ensure_foreign_keys(conn: sqlite3.Connection) -> None:
    enforced = conn.execute("PRAGMA foreign_keys").fetchone()[0]
    if not enforced:
        if conn.in_transaction:
            raise sqlite3.IntegrityError(
                "retention requires foreign_keys=ON, which cannot be"
                " enabled inside an active transaction"
            )
        conn.execute("PRAGMA foreign_keys=ON")
        enforced = conn.execute("PRAGMA foreign_keys").fetchone()[0]
        if not enforced:
            raise sqlite3.IntegrityError("retention requires foreign_keys=ON")


def apply_retention(conn: sqlite3.Connection, *, days: int, now: datetime) -> int:
    """Delete owned events older than the cutoff; return the deleted count.

    The delete cascades to the encrypted private originals
    (``request_original_ips``) through ``ON DELETE CASCADE``, which
    requires foreign keys to be enforced on this connection. A
    ``PRAGMA foreign_keys=ON`` issued inside an active transaction is
    silently ignored when keys were off, so enforcement is verified,
    not just claimed: when keys are off inside the caller's active
    transaction the delete fails closed before touching any row;
    otherwise keys are enabled (a no-op outside a transaction, never a
    commit of caller work) and verified before deleting. Only owned
    ``requests`` rows (and their private sidecars) go; sources, auth,
    usage and allowance tables are preserved, and source logs are never
    touched.
    """
    _ensure_foreign_keys(conn)
    cutoff = retention_cutoff_utc(days, now=now)
    cursor = conn.execute("DELETE FROM requests WHERE ts_utc < ?", (cutoff,))
    return cursor.rowcount if cursor.rowcount is not None else 0


def apply_retention_for_site(
    conn: sqlite3.Connection, *, site_id: str, days: int, now: datetime
) -> int:
    """Delete owned events of one site older than the cutoff.

    Same guarantees as :func:`apply_retention`, scoped to ``site_id``
    so per-site retention overrides delete only that site's rows.
    """
    _ensure_foreign_keys(conn)
    cutoff = retention_cutoff_utc(days, now=now)
    cursor = conn.execute(
        "DELETE FROM requests WHERE site_id = ? AND ts_utc < ?", (site_id, cutoff)
    )
    deleted = cursor.rowcount if cursor.rowcount is not None else 0
    # Error entries are owned imported data too: per-site retention
    # clears them with the same cutoff. The table exists from schema
    # 11 on; older stores simply have nothing to clear.
    tables = {
        row[0]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    }
    if "error_events" in tables:
        cursor = conn.execute(
            "DELETE FROM error_events WHERE site_id = ? AND ts_utc < ?",
            (site_id, cutoff),
        )
        deleted += cursor.rowcount if cursor.rowcount is not None else 0
    return deleted
