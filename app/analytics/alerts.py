"""Deterministic alert rule evaluation (P5).

Fixed rule set, evaluated over documented windows against the same
stored requests every other consumer reads — dashboard, API and
digest agree by construction. Pure reads: no state writes, no
network, no model calls. ``now`` is injected so schedule ticks are
testable with a controlled clock.

Windows (all UTC, half-open ``[from, to)``):
- recent: the 60 minutes before ``now``;
- baseline: the 24 hours before the recent window;
- AI recent: the 24 hours before ``now``;
- AI baseline: the 30 days before the AI recent window.

Rules:
- ``error_rate``: 5xx share of recent requests at or above the
  per-site percent threshold, with at least 10 recent requests (fewer
  proves nothing — a single 500 is not a spike).
- ``not_found_spike``: recent exact-404 count at or above the
  per-site count threshold and above the baseline hourly mean.
- ``new_ai_crawler``: claimed ``ai_crawler`` rule ids in the AI
  recent window absent from the AI baseline window. Claims only —
  never verified identity; the payload says so.
- ``stale_data``: newest stored request older than the per-site
  hours threshold. Judged on data timestamps, never on import
  wall-clock: importing an old file is not fresh data. Sites with no
  stored requests stay quiet (nothing overdue yet — documented, not
  assumed).
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta

from app.analytics import queries, service
from app.analytics.contracts import AnalyticsFilter, TimeWindow
from app.analytics.rules import Rule

RULE_ERROR_RATE = "error_rate"
RULE_NOT_FOUND = "not_found_spike"
RULE_NEW_AI = "new_ai_crawler"
RULE_STALE = "stale_data"

ALL_RULES = (RULE_ERROR_RATE, RULE_NOT_FOUND, RULE_NEW_AI, RULE_STALE)

RECENT_MINUTES = 60
BASELINE_HOURS = 24
AI_RECENT_DAYS = 1
AI_BASELINE_DAYS = 30
MIN_RECENT_REQUESTS = 10


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat()


def _window_entry(time_from: datetime, time_to: datetime) -> dict[str, str]:
    return {"time_from": _iso(time_from), "time_to": _iso(time_to)}


def _base_finding(rule_id: str, *, window: dict[str, str], fired: bool) -> dict[str, object]:
    return {"rule_id": rule_id, "fired": fired, "window": window}


def _evaluate_error_rate(
    conn: sqlite3.Connection,
    site_id: str,
    threshold_pct: int,
    *,
    recent_from: datetime,
    now: datetime,
    baseline_from: datetime,
) -> dict[str, object]:
    recent = queries.window_status_counts(
        conn, site_id=site_id, since_ts=_iso(recent_from), until_ts=_iso(now)
    )
    baseline = queries.window_status_counts(
        conn,
        site_id=site_id,
        since_ts=_iso(baseline_from),
        until_ts=_iso(recent_from),
    )
    recent_rate = 100.0 * recent["5xx"] / recent["total"] if recent["total"] else 0.0
    baseline_rate = 100.0 * baseline["5xx"] / baseline["total"] if baseline["total"] else 0.0
    fired = recent["total"] >= MIN_RECENT_REQUESTS and recent_rate >= float(threshold_pct)
    finding = _base_finding(
        RULE_ERROR_RATE,
        window=_window_entry(recent_from, now),
        fired=fired,
    )
    finding.update(
        {
            "current": {
                "requests": recent["total"],
                "server_errors": recent["5xx"],
                "error_rate_pct": round(recent_rate, 2),
            },
            "threshold": {"error_rate_pct": threshold_pct},
            "baseline": {
                "window": _window_entry(baseline_from, recent_from),
                "requests": baseline["total"],
                "error_rate_pct": round(baseline_rate, 2),
            },
        }
    )
    return finding


def _evaluate_not_found(
    conn: sqlite3.Connection,
    site_id: str,
    threshold_count: int,
    *,
    recent_from: datetime,
    now: datetime,
    baseline_from: datetime,
) -> dict[str, object]:
    recent = queries.window_404_count(
        conn, site_id=site_id, since_ts=_iso(recent_from), until_ts=_iso(now)
    )
    baseline = queries.window_404_count(
        conn,
        site_id=site_id,
        since_ts=_iso(baseline_from),
        until_ts=_iso(recent_from),
    )
    baseline_hourly_mean = baseline / BASELINE_HOURS
    fired = recent >= threshold_count and recent > baseline_hourly_mean
    finding = _base_finding(
        RULE_NOT_FOUND,
        window=_window_entry(recent_from, now),
        fired=fired,
    )
    finding.update(
        {
            "current": {"not_found_404": recent},
            "threshold": {"not_found_404": threshold_count},
            "baseline": {
                "window": _window_entry(baseline_from, recent_from),
                "not_found_404": baseline,
                "hourly_mean": round(baseline_hourly_mean, 2),
            },
        }
    )
    return finding


def _ai_rule_ids(
    conn: sqlite3.Connection,
    site_id: str,
    rules: list[Rule],
    *,
    time_from: datetime,
    time_to: datetime,
    now: datetime,
) -> list[str]:
    filt = AnalyticsFilter(
        site_id=site_id,
        window=TimeWindow(time_from=time_from, time_to=time_to),
    )
    findings = service.crawler_claims(conn, filt, rules, observation_time=now)
    return sorted({finding.rule_id for finding in findings if finding.category == "ai_crawler"})


def _evaluate_new_ai(
    conn: sqlite3.Connection,
    site_id: str,
    rules: list[Rule],
    *,
    now: datetime,
    ai_recent_from: datetime,
    ai_baseline_from: datetime,
) -> dict[str, object]:
    recent_ids = _ai_rule_ids(conn, site_id, rules, time_from=ai_recent_from, time_to=now, now=now)
    baseline_ids = _ai_rule_ids(
        conn,
        site_id,
        rules,
        time_from=ai_baseline_from,
        time_to=ai_recent_from,
        now=now,
    )
    new_ids = sorted(set(recent_ids) - set(baseline_ids))
    finding = _base_finding(
        RULE_NEW_AI,
        window=_window_entry(ai_recent_from, now),
        fired=bool(new_ids),
    )
    finding.update(
        {
            "current": {"claimed_ai_rule_ids": recent_ids, "new_rule_ids": new_ids},
            "threshold": {},
            "baseline": {
                "window": _window_entry(ai_baseline_from, ai_recent_from),
                "claimed_ai_rule_ids": baseline_ids,
            },
            "limitation": (
                "claimed User-Agent identity only — never a verified crawler; verify before acting"
            ),
        }
    )
    return finding


def _evaluate_stale(
    conn: sqlite3.Connection,
    site_id: str,
    threshold_hours: int,
    *,
    now: datetime,
) -> dict[str, object]:
    newest_request = queries.latest_request_ts(conn, site_id=site_id)
    finding = _base_finding(
        RULE_STALE, window=_window_entry(now - timedelta(hours=1), now), fired=False
    )
    if newest_request is None:
        landed = queries.latest_completed_import_at(conn, site_id=site_id) is not None
        finding.update(
            {
                "current": {"last_data_at": None},
                "threshold": {"stale_hours": threshold_hours},
                "baseline": {},
                "limitation": (
                    "imports landed but no requests stored yet — quiet until first data lands"
                    if landed
                    else "no completed import yet — quiet until first data lands"
                ),
            }
        )
        return finding
    last_data_at = newest_request
    age_hours = (now - datetime.fromisoformat(last_data_at)).total_seconds() / 3600.0
    fired = age_hours >= float(threshold_hours)
    finding["fired"] = fired
    finding.update(
        {
            "current": {
                "last_data_at": last_data_at,
                "age_hours": round(age_hours, 2),
            },
            "threshold": {"stale_hours": threshold_hours},
            "baseline": {},
        }
    )
    return finding


def evaluate(
    conn: sqlite3.Connection,
    site_id: str,
    rules: list[Rule],
    settings: dict[str, str],
    *,
    now: datetime,
) -> dict[str, object]:
    """Evaluate every fixed rule for one site at ``now``.

    ``settings`` is the per-site settings mapping (thresholds fall
    back to code defaults on unparsable values — fail closed toward
    documented defaults, never toward silence or spurious fire).
    """
    now = now.astimezone(UTC)
    recent_from = now - timedelta(minutes=RECENT_MINUTES)
    baseline_from = recent_from - timedelta(hours=BASELINE_HOURS)
    ai_recent_from = now - timedelta(days=AI_RECENT_DAYS)
    ai_baseline_from = ai_recent_from - timedelta(days=AI_BASELINE_DAYS)

    def _int(key: str, default: int) -> int:
        try:
            return int(settings.get(key, default))
        except (TypeError, ValueError):
            return default

    findings = [
        _evaluate_error_rate(
            conn,
            site_id,
            _int("alert_error_rate_pct", 5),
            recent_from=recent_from,
            now=now,
            baseline_from=baseline_from,
        ),
        _evaluate_not_found(
            conn,
            site_id,
            _int("alert_404_count", 50),
            recent_from=recent_from,
            now=now,
            baseline_from=baseline_from,
        ),
        _evaluate_new_ai(
            conn,
            site_id,
            rules,
            now=now,
            ai_recent_from=ai_recent_from,
            ai_baseline_from=ai_baseline_from,
        ),
        _evaluate_stale(conn, site_id, _int("alert_stale_hours", 24), now=now),
    ]
    return {
        "site_id": site_id,
        "evaluated_at": _iso(now),
        "rules": findings,
    }
