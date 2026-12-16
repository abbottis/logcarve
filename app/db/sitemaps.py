"""Sitemap snapshot storage: latest snapshots plus observed URL sets (P4).

Snapshots are written only by the explicit admin refresh action, never
automatically. Only recent snapshots are kept per site; reconciliation
always uses the latest successful one.
"""

from __future__ import annotations

import sqlite3

KEEP_PER_SITE = 5


def latest_snapshot(
    conn: sqlite3.Connection, site_id: str
) -> dict[str, object] | None:
    """Latest successful snapshot for a site, else None."""
    row = conn.execute(
        "SELECT id, sitemap_url, fetched_at, url_count, truncated FROM sitemap_snapshots"
        " WHERE site_id = ? AND status = 'completed' ORDER BY id DESC LIMIT 1",
        (site_id,),
    ).fetchone()
    if row is None:
        return None
    return {
        "id": row[0],
        "sitemap_url": row[1],
        "fetched_at": row[2],
        "url_count": row[3],
        "truncated": bool(row[4]),
    }


def snapshot_urls(conn: sqlite3.Connection, snapshot_id: int) -> list[str]:
    rows = conn.execute(
        "SELECT path FROM sitemap_urls WHERE snapshot_id = ? ORDER BY rowid",
        (snapshot_id,),
    ).fetchall()
    return [row[0] for row in rows]


def record_attempt(
    conn: sqlite3.Connection,
    *,
    site_id: str,
    sitemap_url: str,
    fetched_at: str,
    status: str,
    error_summary: str | None,
    paths: tuple[str, ...] = (),
    truncated: bool = False,
) -> int:
    """Store one refresh attempt (success or failure); prunes old snapshots."""
    cursor = conn.execute(
        "INSERT INTO sitemap_snapshots (site_id, sitemap_url, fetched_at,"
        " url_count, truncated, status, error_summary) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (site_id, sitemap_url, fetched_at, len(paths), truncated, status, error_summary),
    )
    snapshot_id = cursor.lastrowid
    for path in paths:
        conn.execute(
            "INSERT INTO sitemap_urls (snapshot_id, path) VALUES (?, ?)",
            (snapshot_id, path),
        )
    kept = conn.execute(
        "SELECT id FROM sitemap_snapshots WHERE site_id = ? ORDER BY id DESC",
        (site_id,),
    ).fetchall()
    for (old_id,) in kept[KEEP_PER_SITE:]:
        # Explicit child delete: foreign-key enforcement is off by
        # default, so ON DELETE CASCADE cannot be relied upon here.
        conn.execute("DELETE FROM sitemap_urls WHERE snapshot_id = ?", (old_id,))
        conn.execute("DELETE FROM sitemap_snapshots WHERE id = ?", (old_id,))
    return snapshot_id
