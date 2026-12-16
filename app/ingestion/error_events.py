"""Optional error-log envelope for 5xx correlation (P2b).

One JSON object per line, deliberately narrow — this is not a native
Nginx/Apache/Caddy/Traefik error-log grammar (each of those would need
its own fixture suite before any claim). Operators export the entries
they want correlated into this envelope:

``{"ts": "2026-10-28T10:15:33Z", "level": "error", "message": "..."}``

- ``ts``: strict ISO-8601 instant (same rules as access presets).
- ``level``: case-insensitive ``debug/info/warn/warning/error/
  critical`` (``warn`` normalizes to ``warning``).
- ``message``: 1..4000 chars after control-stripping, secret-masked
  at parse time; never a raw line, never attacker formatting.

Unknown keys are ignored, never stored. Rejections reuse the shared
fixed codes (``malformed_line``, ``invalid_time``,
``oversized_field``, ``oversized_line``, ``invalid_encoding``) with
withheld diagnostics. Messages stay admin-UI-only: they never reach
the external API, exports, model tools or errors.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from app.ingestion import combined as _combined
from app.ingestion.combined import Limits, LineRejection

MAX_MESSAGE_LEN = 4000

_LEVELS = {
    "debug": "debug",
    "info": "info",
    "warn": "warning",
    "warning": "warning",
    "error": "error",
    "critical": "critical",
}


@dataclass(frozen=True)
class ErrorEvent:
    """One validated error-log entry (UTC instant, level, masked message)."""

    timestamp_utc: object
    level: str
    message: str


def parse_error_line(
    raw: bytes,
    *,
    line_number: int = 0,
    byte_offset: int = 0,
    limits: Limits | None = None,
) -> ErrorEvent | LineRejection:
    """Parse one JSONL error envelope line or reject with a fixed code."""
    limits = limits or Limits()

    def reject(reason: str) -> LineRejection:
        return LineRejection(line_number, byte_offset, reason, _combined._excerpt(reason, limits))

    if len(raw) > limits.max_line_bytes:
        return reject("oversized_line")
    try:
        line = raw.decode("utf-8")
    except UnicodeDecodeError:
        return reject("invalid_encoding")
    if not line.strip():
        return reject("malformed_line")
    try:
        obj = json.loads(line)
    except (ValueError, RecursionError):
        return reject("malformed_line")
    if not isinstance(obj, dict):
        return reject("malformed_line")
    ts = obj.get("ts")
    if not isinstance(ts, str) or not ts:
        return reject("invalid_time")
    try:
        timestamp_utc, _offset = _combined._normalize_iso8601_time(ts)
    except ValueError:
        return reject("invalid_time")
    level = obj.get("level")
    if not isinstance(level, str):
        return reject("malformed_line")
    normalized_level = _LEVELS.get(level.strip().lower())
    if normalized_level is None:
        return reject("malformed_line")
    message = obj.get("message")
    if not isinstance(message, str):
        return reject("malformed_line")
    cleaned = _combined._strip_controls(message)
    if not cleaned:
        return reject("malformed_line")
    if len(message) > MAX_MESSAGE_LEN or len(cleaned) > MAX_MESSAGE_LEN:
        return reject("oversized_field")
    return ErrorEvent(
        timestamp_utc=timestamp_utc,
        level=normalized_level,
        message=_combined.mask_secrets(cleaned),
    )
