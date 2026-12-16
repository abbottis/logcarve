"""Alert state and event-history storage (P5).

One ``alert_states`` row per currently firing rule (``new`` on first
sighting, ``ongoing`` while it keeps firing); resolving deletes the
row and appends a ``resolved`` event. ``alert_events`` is append-only
history: firings, resolutions and notification/digest delivery
outcomes. Repository logic only — no evaluation, no network.
"""

from __future__ import annotations

import json
import sqlite3

#: Event kinds stored in ``alert_events.kind``.
EVENT_FIRED = "fired"
EVENT_RESOLVED = "resolved"
EVENT_NOTIFY_FAILED = "notify_failed"
EVENT_DIGEST_SENT = "digest_sent"
EVENT_DIGEST_FAILED = "digest_failed"

#: Firing states stored in ``alert_states.state``.
STATE_NEW = "new"
STATE_ONGOING = "ongoing"


def get_states(conn: sqlite3.Connection, site_id: str) -> dict[str, dict[str, object]]:
    """Open alert states for a site, keyed by rule id."""
    rows = conn.execute(
        "SELECT rule_id, state, first_fired_at, last_fired_at, detail_json"
        " FROM alert_states WHERE site_id = ?",
        (site_id,),
    ).fetchall()
    states: dict[str, dict[str, object]] = {}
    for rule_id, state, first_fired_at, last_fired_at, detail_json in rows:
        try:
            detail = json.loads(detail_json) if detail_json else {}
        except ValueError:
            detail = {}
        states[rule_id] = {
            "state": state,
            "first_fired_at": first_fired_at,
            "last_fired_at": last_fired_at,
            "detail": detail,
        }
    return states


def upsert_firing(
    conn: sqlite3.Connection,
    *,
    site_id: str,
    rule_id: str,
    at: str,
    detail: dict[str, object],
) -> str:
    """Record a firing evaluation; returns ``new`` or ``ongoing``."""
    row = conn.execute(
        "SELECT state, first_fired_at FROM alert_states WHERE site_id = ? AND rule_id = ?",
        (site_id, rule_id),
    ).fetchone()
    payload = json.dumps(detail, sort_keys=True)
    if row is None:
        conn.execute(
            "INSERT INTO alert_states (site_id, rule_id, state, first_fired_at,"
            " last_fired_at, detail_json) VALUES (?, ?, ?, ?, ?, ?)",
            (site_id, rule_id, STATE_NEW, at, at, payload),
        )
        return STATE_NEW
    conn.execute(
        "UPDATE alert_states SET state = ?, last_fired_at = ?, detail_json = ?"
        " WHERE site_id = ? AND rule_id = ?",
        (STATE_ONGOING, at, payload, site_id, rule_id),
    )
    return STATE_ONGOING


def resolve(conn: sqlite3.Connection, *, site_id: str, rule_id: str, at: str) -> bool:
    """Drop an open state; True when a state was actually open."""
    cursor = conn.execute(
        "DELETE FROM alert_states WHERE site_id = ? AND rule_id = ?",
        (site_id, rule_id),
    )
    return cursor.rowcount > 0


def record_event(
    conn: sqlite3.Connection,
    *,
    site_id: str,
    rule_id: str,
    kind: str,
    at: str,
    summary: dict[str, object] | None = None,
) -> int:
    """Append one history event; returns its row id."""
    cursor = conn.execute(
        "INSERT INTO alert_events (site_id, rule_id, kind, at, summary_json)"
        " VALUES (?, ?, ?, ?, ?)",
        (site_id, rule_id, kind, at, json.dumps(summary or {}, sort_keys=True)),
    )
    return int(cursor.lastrowid)


def recent_events(
    conn: sqlite3.Connection, site_id: str, *, limit: int = 100
) -> list[dict[str, object]]:
    """Newest-first bounded event history for a site."""
    rows = conn.execute(
        "SELECT rule_id, kind, at, summary_json FROM alert_events"
        " WHERE site_id = ? ORDER BY id DESC LIMIT ?",
        (site_id, max(1, min(limit, 500))),
    ).fetchall()
    events: list[dict[str, object]] = []
    for rule_id, kind, at, summary_json in rows:
        try:
            summary = json.loads(summary_json) if summary_json else {}
        except ValueError:
            summary = {}
        events.append({"rule_id": rule_id, "kind": kind, "at": at, "summary": summary})
    return events


def prune_events(conn: sqlite3.Connection, site_id: str, *, keep_days: int) -> int:
    """Delete history older than ``keep_days``; returns deleted rows."""
    from datetime import UTC, datetime, timedelta

    cutoff = (datetime.now(UTC) - timedelta(days=keep_days)).isoformat()
    cursor = conn.execute(
        "DELETE FROM alert_events WHERE site_id = ? AND at < ?",
        (site_id, cutoff),
    )
    return cursor.rowcount
