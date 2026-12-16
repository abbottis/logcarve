"""Per-site settings for multi-site operation (P1).

A small allowlisted key/value store scoped to one site. Reads fall back
to code defaults when a site has no row, so pre-P1 databases and sites
created by import work unchanged. Writes validate both key and value;
unknown keys and out-of-range values are rejected before any write.

Egress-related keys (bot verification, sitemap fetch, alert webhooks)
default to off. This module only stores the flags; each feature enforces
its own opt-in, so a stored ``1`` can never enable a feature whose code
path is absent or disabled.
"""

from __future__ import annotations

import re
import sqlite3
from datetime import UTC, datetime

#: Site id charset for admin-created sites: DNS/label-safe, bounded.
SITE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-]{0,127}$")

#: Hostname charset for admin-created sites: plain hostnames only.
HOSTNAME_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$")

MAX_NAME_LEN = 128
MAX_URL_LEN = 2048
MAX_RETENTION_DAYS = 3650


def _is_off(value: str) -> bool:
    return value in ("0", "")


def _validate_flag(value: str) -> str | None:
    if value in ("0", "1"):
        return None
    return "must be 0 or 1"


def _validate_retention_days(value: str) -> str | None:
    if value == "":
        return None
    if not re.fullmatch(r"[0-9]{1,5}", value):
        return "must be empty or 1-3650"
    if not 1 <= int(value) <= MAX_RETENTION_DAYS:
        return "must be empty or 1-3650"
    return None


def _validate_http_url(value: str, *, https_only: bool) -> str | None:
    if value == "":
        return None
    if len(value) > MAX_URL_LEN:
        return "url too long"
    if https_only and not value.startswith("https://"):
        return "must be an https URL"
    if not https_only and not value.startswith(("https://", "http://")):
        return "must be an http(s) URL"
    if any(ch.isspace() or ord(ch) < 32 for ch in value):
        return "url contains invalid characters"
    return None


def _validate_sitemap_url(value: str) -> str | None:
    return _validate_http_url(value, https_only=False)


def _validate_webhook_url(value: str) -> str | None:
    return _validate_http_url(value, https_only=True)


def _validate_int_range(minimum: int, maximum: int):
    def _check(value: str) -> str | None:
        # Empty means "use the documented default", mirroring
        # retention_days; evaluation falls back to defaults.
        if value == "":
            return None
        if not re.fullmatch(r"[0-9]{1,7}", value):
            return f"must be empty or {minimum}-{maximum}"
        if not minimum <= int(value) <= maximum:
            return f"must be empty or {minimum}-{maximum}"
        return None

    return _check


def _validate_webhook_secret(value: str) -> str | None:
    if value == "":
        return None
    if not 16 <= len(value) <= 256:
        return "must be empty or 16-256 characters"
    if any(ch.isspace() or ord(ch) < 32 for ch in value):
        return "must not contain whitespace or control characters"
    return None


#: Allowlisted keys with (default, validator). Validators return None
#: when the value is acceptable, else a short reason string.
SETTING_DEFS: dict[str, tuple[str, object]] = {
    "retention_days": ("", _validate_retention_days),
    "bot_verify_enabled": ("0", _validate_flag),
    "sitemap_enabled": ("0", _validate_flag),
    "sitemap_url": ("", _validate_sitemap_url),
    "alerts_enabled": ("0", _validate_flag),
    "alert_webhook_url": ("", _validate_webhook_url),
    "alert_webhook_secret": ("", _validate_webhook_secret),
    "alert_error_rate_pct": ("5", _validate_int_range(1, 100)),
    "alert_404_count": ("50", _validate_int_range(1, 1000000)),
    "alert_stale_hours": ("24", _validate_int_range(1, 720)),
    "alert_digest_enabled": ("0", _validate_flag),
}


def validate_key(key: object) -> str | None:
    """Return an error reason for an unknown key, else None."""
    if not isinstance(key, str) or key not in SETTING_DEFS:
        return "unknown setting key"
    return None


def validate_value(key: str, value: object) -> str | None:
    """Return an error reason for a bad value, else None."""
    if not isinstance(value, str):
        return "value must be a string"
    _default, validator = SETTING_DEFS[key]
    return validator(value)


def site_exists(conn: sqlite3.Connection, site_id: str) -> bool:
    return conn.execute("SELECT 1 FROM sites WHERE id = ?", (site_id,)).fetchone() is not None


def get_all(conn: sqlite3.Connection, site_id: str) -> dict[str, str]:
    """All known settings for a site; missing rows yield defaults."""
    stored = {
        row[0]: row[1]
        for row in conn.execute(
            "SELECT key, value FROM site_settings WHERE site_id = ?", (site_id,)
        ).fetchall()
    }
    return {key: stored.get(key, default) for key, (default, _v) in SETTING_DEFS.items()}


def set_many(conn: sqlite3.Connection, site_id: str, values: dict) -> None:
    """Validate then persist settings; raises ValueError before any write."""
    if not site_exists(conn, site_id):
        raise ValueError("unknown site")
    for key, value in values.items():
        key_error = validate_key(key)
        if key_error is not None:
            raise ValueError(f"{key}: {key_error}")
        value_error = validate_value(key, value)
        if value_error is not None:
            raise ValueError(f"{key}: {value_error}")
    now = datetime.now(UTC).isoformat()
    for key, value in values.items():
        conn.execute(
            "INSERT INTO site_settings (site_id, key, value, updated_at)"
            " VALUES (?, ?, ?, ?)"
            " ON CONFLICT (site_id, key) DO UPDATE"
            " SET value = excluded.value, updated_at = excluded.updated_at",
            (site_id, key, value, now),
        )


def effective_retention_days(conn: sqlite3.Connection, site_id: str, *, global_days: int) -> int:
    """Per-site retention override, else the global value."""
    row = conn.execute(
        "SELECT value FROM site_settings WHERE site_id = ? AND key = 'retention_days'",
        (site_id,),
    ).fetchone()
    if row is None or row[0] == "":
        return global_days
    return int(row[0])


def egress_enabled(conn: sqlite3.Connection, site_id: str, key: str) -> bool:
    """Whether an opt-in egress flag is explicitly enabled (default off)."""
    row = conn.execute(
        "SELECT value FROM site_settings WHERE site_id = ? AND key = ?", (site_id, key)
    ).fetchone()
    if row is None:
        return False
    return not _is_off(row[0])


def validate_site_id(value: object) -> str | None:
    """Error reason for a bad new-site id, else None."""
    if not isinstance(value, str):
        return "site id must be text"
    cleaned = value.strip()
    if not cleaned or not SITE_ID_RE.fullmatch(cleaned):
        return "site id must be 1-128 chars: letters, digits, _, -, ."
    return None


def validate_hostname(value: object) -> str | None:
    """Error reason for a bad site hostname, else None."""
    if not isinstance(value, str):
        return "hostname must be text"
    cleaned = value.strip().lower()
    if not cleaned or len(cleaned) > 253 or not HOSTNAME_RE.fullmatch(cleaned):
        return "hostname must be 1-253 chars: letters, digits, dots, hyphens"
    return None


def validate_site_name(value: object) -> str | None:
    """Error reason for a bad site display name, else None."""
    if not isinstance(value, str):
        return "name must be text"
    cleaned = value.strip()
    if not cleaned or len(cleaned) > MAX_NAME_LEN:
        return "name must be 1-128 characters"
    if any(ord(ch) < 32 for ch in cleaned):
        return "name contains invalid characters"
    return None
