"""Signed webhook delivery for alerts and digests (P5)."""

from __future__ import annotations

import hashlib
import hmac
import json
import urllib.request
from datetime import UTC, datetime
from urllib.parse import urlsplit

#: Delivery timeout per attempt; attempts are immediate and bounded —
#: no backoff sleeps inside request handling or CLI ticks.
TIMEOUT_S = 10.0
MAX_ATTEMPTS = 3

SIGNATURE_HEADER = "X-LogCarve-Signature"
TIMESTAMP_HEADER = "X-LogCarve-Timestamp"


def canonical_body(payload: dict[str, object]) -> bytes:
    """Canonical JSON bytes covered by the signature (sorted, compact)."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def signature_for(secret: str, body: bytes) -> str:
    """Hex HMAC-SHA256 of the canonical body (``sha256=`` prefixed)."""
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_signature(secret: str, body: bytes, signature: str) -> bool:
    """Constant-time check of a received signature header value."""
    expected = signature_for(secret, body)
    return hmac.compare_digest(expected, signature)


def _check_url(url: str, *, allow_http: bool) -> str | None:
    parts = urlsplit(url)
    if (parts.scheme == "https" or (allow_http and parts.scheme == "http")) and (
        parts.hostname and not any(ch.isspace() or ord(ch) < 32 for ch in url)
    ):
        return None
    return "webhook URL must be an https URL"


def _post_once(
    url: str, body: bytes, headers: dict[str, str], transport=None
) -> tuple[bool, str | None]:
    if transport is not None:
        return transport(url, body, headers)
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_S) as response:
            status = response.status
    except OSError as exc:  # fail closed: network/HTTP errors never raise
        return False, f"{type(exc).__name__}: {exc}"[:200]
    if 200 <= status < 300:
        return True, None
    return False, f"http_{status}"


def send_signed(
    url: str,
    secret: str,
    payload: dict[str, object],
    *,
    transport=None,
    allow_http: bool = False,
) -> tuple[bool, str | None]:
    """POST a signed JSON payload; ``(delivered, error)``.

    Fails closed: bad URLs, missing secrets and transport errors
    return ``(False, reason)`` instead of raising. ``transport`` is a
    ``(url, body, headers) -> (bool, str | None)`` seam for tests;
    production always uses the real HTTPS POST. ``allow_http`` exists
    for loopback-only tests — settings validation keeps production
    HTTPS-only.
    """
    if not url:
        return False, "webhook_url_missing"
    if not secret:
        return False, "webhook_secret_missing"
    url_error = _check_url(url, allow_http=allow_http)
    if url_error is not None:
        return False, "webhook_url_rejected"
    stamped = dict(payload)
    stamped.setdefault("sent_at", datetime.now(UTC).isoformat())
    body = canonical_body(stamped)
    headers = {
        "Content-Type": "application/json",
        SIGNATURE_HEADER: signature_for(secret, body),
        TIMESTAMP_HEADER: stamped["sent_at"],
    }
    last_error: str | None = "not_attempted"
    for _ in range(MAX_ATTEMPTS):
        delivered, last_error = _post_once(url, body, headers, transport=transport)
        if delivered:
            return True, None
    return False, last_error
