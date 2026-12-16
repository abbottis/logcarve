"""Bot verification cache reads/writes keyed by client pseudonym (P3).

No raw address is ever stored: the pseudonym (HMAC hex) is the key,
and only the verdict, provider, method and timestamps persist.
Readers ignore expired rows; retention prunes them.
"""

from __future__ import annotations

import sqlite3


def table_present(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'bot_verification_cache'"
    ).fetchone()
    return row is not None


def get_many(
    conn: sqlite3.Connection, pseudonyms: list[str], *, now_iso: str
) -> dict[str, dict[str, str]]:
    """Unexpired verdicts for a page of pseudonyms; empty when table is absent."""
    if not pseudonyms or not table_present(conn):
        return {}
    placeholders = ",".join(["?"] * len(pseudonyms))
    rows = conn.execute(
        "SELECT pseudonym, provider, verdict, method, checked_at FROM"
        " bot_verification_cache WHERE pseudonym IN (" + placeholders + ")"
        " AND expires_at > ?",
        (*pseudonyms, now_iso),
    ).fetchall()
    return {
        row[0]: {
            "provider": row[1],
            "verdict": row[2],
            "method": row[3],
            "checked_at": row[4],
        }
        for row in rows
    }


def store_many(conn: sqlite3.Connection, pending) -> int:
    """Upsert pending verdicts; returns the stored count."""
    count = 0
    for item in pending:
        conn.execute(
            "INSERT INTO bot_verification_cache (pseudonym, provider, verdict,"
            " method, checked_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)"
            " ON CONFLICT (pseudonym) DO UPDATE SET provider = excluded.provider,"
            " verdict = excluded.verdict, method = excluded.method,"
            " checked_at = excluded.checked_at, expires_at = excluded.expires_at",
            (
                item.pseudonym,
                item.provider,
                item.verdict,
                item.method,
                item.checked_at,
                item.expires_at,
            ),
        )
        count += 1
    return count


def prune_expired(conn: sqlite3.Connection, *, now_iso: str) -> int:
    """Delete expired verdicts; returns the removed count."""
    if not table_present(conn):
        return 0
    cursor = conn.execute("DELETE FROM bot_verification_cache WHERE expires_at <= ?", (now_iso,))
    return cursor.rowcount if cursor.rowcount is not None else 0
