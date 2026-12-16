"""Alert evaluation orchestration: states, notifications, digests (P5).

Pure evaluation lives in :mod:`app.analytics.alerts`; storage in
:mod:`app.db.alerts`; delivery in :mod:`app.notify.webhook`. This
module binds them: it advances per-rule state (new/ongoing/resolved),
sends minimized signed payloads on transitions, and builds the
scheduled digest from the same deterministic summary the dashboard
shows. ``transport`` is the webhook seam for tests; production
passes ``None`` for the real HTTPS POST.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta

from app.analytics import alerts as alert_rules
from app.analytics import service
from app.analytics.contracts import AnalyticsFilter, TimeWindow
from app.analytics.rules import Rule
from app.db import alerts as alert_store
from app.db import site_settings
from app.notify import webhook as _webhook

DIGEST_WINDOW_HOURS = 24


def _payload_base(kind: str, site_id: str, now: datetime) -> dict[str, object]:
    return {"type": kind, "site_id": site_id, "generated_at": now.isoformat()}


def _alert_payload(
    site_id: str,
    rule_id: str,
    state: str,
    finding: dict[str, object],
    *,
    now: datetime,
) -> dict[str, object]:
    """Minimized transition payload: counts and windows only.

    Never carries raw lines, client addresses, query values, secrets,
    webhook URLs or User-Agent strings — only aggregate counts, rule
    ids, thresholds and the evaluated windows.
    """
    payload = _payload_base("alert", site_id, now)
    payload.update(
        {
            "rule_id": rule_id,
            "state": state,
            "window": finding.get("window", {}),
            "current": finding.get("current", {}),
            "threshold": finding.get("threshold", {}),
            "baseline": finding.get("baseline", {}),
        }
    )
    limitation = finding.get("limitation")
    if isinstance(limitation, str) and limitation:
        payload["limitation"] = limitation
    return payload


def _notify(
    conn: sqlite3.Connection,
    *,
    site_id: str,
    settings: dict[str, str],
    payload: dict[str, object],
    now: datetime,
    transport=None,
) -> tuple[bool, str | None]:
    """Send one payload when delivery is configured; fail closed."""
    url = settings.get("alert_webhook_url", "")
    secret = settings.get("alert_webhook_secret", "")
    if not url:
        return False, "webhook_url_missing"
    delivered, error = _webhook.send_signed(url, secret, payload, transport=transport)
    return delivered, error


def run_evaluation(
    conn: sqlite3.Connection,
    site_id: str,
    rules: list[Rule],
    *,
    now: datetime,
    transport=None,
    prune_keep_days: int = 90,
) -> dict[str, object]:
    """Evaluate all rules, advance states, notify on transitions."""
    now = now.astimezone(UTC)
    settings = site_settings.get_all(conn, site_id)
    if settings.get("alerts_enabled") != "1":
        return {
            "site_id": site_id,
            "evaluated_at": now.isoformat(),
            "enabled": False,
            "transitions": [],
        }
    report = alert_rules.evaluate(conn, site_id, rules, settings, now=now)
    open_states = alert_store.get_states(conn, site_id)
    transitions: list[dict[str, object]] = []
    for finding in report["rules"]:
        assert isinstance(finding, dict)
        rule_id = str(finding["rule_id"])
        fired = bool(finding["fired"])
        if fired:
            state = alert_store.upsert_firing(
                conn,
                site_id=site_id,
                rule_id=rule_id,
                at=now.isoformat(),
                detail={
                    "current": finding.get("current", {}),
                    "window": finding.get("window", {}),
                },
            )
            alert_store.record_event(
                conn,
                site_id=site_id,
                rule_id=rule_id,
                kind=alert_store.EVENT_FIRED,
                at=now.isoformat(),
                summary={"state": state},
            )
            if state == alert_store.STATE_NEW:
                payload = _alert_payload(site_id, rule_id, state, finding, now=now)
                delivered, error = _notify(
                    conn,
                    site_id=site_id,
                    settings=settings,
                    payload=payload,
                    now=now,
                    transport=transport,
                )
                if not delivered:
                    alert_store.record_event(
                        conn,
                        site_id=site_id,
                        rule_id=rule_id,
                        kind=alert_store.EVENT_NOTIFY_FAILED,
                        at=now.isoformat(),
                        summary={"error": error or "unknown"},
                    )
                transitions.append({"rule_id": rule_id, "state": state, "notified": delivered})
            else:
                transitions.append({"rule_id": rule_id, "state": state, "notified": False})
        elif rule_id in open_states:
            alert_store.resolve(conn, site_id=site_id, rule_id=rule_id, at=now.isoformat())
            alert_store.record_event(
                conn,
                site_id=site_id,
                rule_id=rule_id,
                kind=alert_store.EVENT_RESOLVED,
                at=now.isoformat(),
                summary={},
            )
            payload = _alert_payload(site_id, rule_id, "resolved", finding, now=now)
            delivered, error = _notify(
                conn,
                site_id=site_id,
                settings=settings,
                payload=payload,
                now=now,
                transport=transport,
            )
            if not delivered:
                alert_store.record_event(
                    conn,
                    site_id=site_id,
                    rule_id=rule_id,
                    kind=alert_store.EVENT_NOTIFY_FAILED,
                    at=now.isoformat(),
                    summary={"error": error or "unknown"},
                )
            transitions.append({"rule_id": rule_id, "state": "resolved", "notified": delivered})
    alert_store.prune_events(conn, site_id, keep_days=prune_keep_days)
    return {
        "site_id": site_id,
        "evaluated_at": now.isoformat(),
        "enabled": True,
        "transitions": transitions,
    }


def run_digest(
    conn: sqlite3.Connection,
    site_id: str,
    rules: list[Rule],
    *,
    now: datetime,
    transport=None,
    window_hours: int = DIGEST_WINDOW_HOURS,
) -> dict[str, object]:
    """Build and deliver the scheduled summary digest (P5).

    Numbers come from :func:`service.summarize` over the digest
    window — the same deterministic summary the dashboard shows for
    that window, so digest and dashboard agree by construction.
    """
    now = now.astimezone(UTC)
    settings = site_settings.get_all(conn, site_id)
    if settings.get("alert_digest_enabled") != "1":
        return {
            "site_id": site_id,
            "generated_at": now.isoformat(),
            "enabled": False,
            "delivered": False,
        }
    time_from = now - timedelta(hours=window_hours)
    filt = AnalyticsFilter(
        site_id=site_id,
        window=TimeWindow(time_from=time_from, time_to=now),
    )
    summary = service.summarize(conn, filt, rules, observation_time=now)
    payload = _payload_base("digest", site_id, now)
    payload.update(
        {
            "window": {"time_from": time_from.isoformat(), "time_to": now.isoformat()},
            "dashboard": summary,
        }
    )
    delivered, error = _notify(
        conn,
        site_id=site_id,
        settings=settings,
        payload=payload,
        now=now,
        transport=transport,
    )
    alert_store.record_event(
        conn,
        site_id=site_id,
        rule_id="digest",
        kind=(alert_store.EVENT_DIGEST_SENT if delivered else alert_store.EVENT_DIGEST_FAILED),
        at=now.isoformat(),
        summary={} if delivered else {"error": error or "unknown"},
    )
    return {
        "site_id": site_id,
        "generated_at": now.isoformat(),
        "enabled": True,
        "delivered": delivered,
        "error": error,
    }
