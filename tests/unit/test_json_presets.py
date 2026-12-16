"""P2a unit tests: Caddy/Traefik JSON presets.

Hand-verified against tests/fixtures/json/*.jsonl. Timestamps via
stdlib fromtimestamp/fromisoformat (never the parser); pseudonyms via
an independent stdlib HMAC one-liner. Synthetic data only.
"""

import hashlib
import hmac
from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.ingestion.combined import (
    CombinedRecord,
    Limits,
    LineRejection,
    parse_line,
)
from app.ingestion.json_presets import CADDY_JSON, TRAEFIK_JSON

ROOT = Path(__file__).resolve().parent.parent.parent
CADDY = ROOT / "tests" / "fixtures" / "json" / "caddy.jsonl"
TRAEFIK = ROOT / "tests" / "fixtures" / "json" / "traefik.jsonl"
HMAC_KEY = b"p2a-test-hmac-key"


def pseudo(ip: str) -> str:
    return hmac.new(HMAC_KEY, ip.encode("utf-8"), hashlib.sha256).hexdigest()


def lines(path: Path) -> list[bytes]:
    return path.read_bytes().splitlines(keepends=True)


def parse(raw: bytes, format_id: str, **kwargs):
    return parse_line(raw, source_id="s", format_id=format_id, hmac_key=HMAC_KEY, **kwargs)


def test_caddy_normal_line():
    record = parse(lines(CADDY)[0], CADDY_JSON)
    assert isinstance(record, CombinedRecord)
    assert record.format_id == CADDY_JSON
    assert record.timestamp_utc == datetime.fromtimestamp(1793182200.123456, UTC)
    assert record.tz_offset_minutes == 0
    assert (record.request.method, record.request.target_path) == ("GET", "/articles")
    assert record.request.http_version == "HTTP/1.1"
    assert "token" not in record.request.target_path
    assert "page" not in record.request.target_path
    assert record.status == 200
    assert record.bytes_sent == 153
    assert record.duration_ms == pytest.approx(1.234)
    assert record.client_pseudonym == pseudo("203.0.113.20")
    assert record.referer_host == "example.org"
    assert record.extra.referer_scheme == "https"
    assert record.extra.referer_path == "/old"
    assert record.user_agent == "Mozilla/5.0 (compatible; ExampleBot/1.0)"
    assert record.extra.server_host == "example.org"


def test_caddy_ipv6_missing_timing_and_query_strip():
    record = parse(lines(CADDY)[1], CADDY_JSON)
    assert isinstance(record, CombinedRecord)
    assert record.client_pseudonym == pseudo("2001:db8::25")
    assert record.request.target_path == "/gone"
    assert record.status == 404
    assert record.bytes_sent == 0
    assert record.duration_ms is None
    assert record.referer_host is None
    assert record.user_agent == "curl/8.0"


def test_caddy_fallback_ip_privacy_and_spoofed_claim():
    record = parse(lines(CADDY)[2], CADDY_JSON)
    assert isinstance(record, CombinedRecord)
    # client_ip absent: remote_ip fallback, still a pseudonym, never plaintext.
    assert record.client_pseudonym == pseudo("198.51.100.9")
    assert "198.51.100.9" not in repr(record)
    # Secrets in path query and Referer credentials are dropped/minimized.
    assert record.request.target_path == "/login"
    assert "hunter2" not in repr(record)
    assert record.referer_host == "example.org"
    assert record.extra.referer_path == "/p"
    assert "pass" not in (record.extra.referer_path or "")
    # Spoofed crawler UA parses as a claim; verification is a later phase.
    assert record.user_agent is not None and "Googlebot" in record.user_agent
    assert record.duration_ms == pytest.approx(20.0)


def test_caddy_rejections():
    raws = lines(CADDY)
    item = parse(raws[3], CADDY_JSON)
    assert isinstance(item, LineRejection) and item.reason == "invalid_status"
    item = parse(raws[4], CADDY_JSON)
    assert isinstance(item, LineRejection) and item.reason == "invalid_time"
    item = parse(raws[5], CADDY_JSON)
    assert isinstance(item, LineRejection) and item.reason == "malformed_line"
    item = parse(raws[6], CADDY_JSON)
    assert isinstance(item, LineRejection) and item.reason == "malformed_line"
    for item in (parse(raws[3], CADDY_JSON), parse(raws[4], CADDY_JSON)):
        assert isinstance(item, LineRejection)
        assert "203.0.113" not in item.excerpt


def test_traefik_normal_line():
    record = parse(lines(TRAEFIK)[0], TRAEFIK_JSON)
    assert isinstance(record, CombinedRecord)
    assert record.format_id == TRAEFIK_JSON
    assert record.timestamp_utc == datetime(2026, 10, 28, 10, 15, 32, 500000, tzinfo=UTC)
    assert record.tz_offset_minutes == 0
    assert (record.request.method, record.request.target_path) == ("GET", "/api/items")
    assert record.request.http_version == "HTTP/1.1"
    assert record.status == 500
    assert record.bytes_sent == 512
    assert record.duration_ms == pytest.approx(2.5)
    assert record.client_pseudonym == pseudo("203.0.113.30")
    assert record.extra.server_host == "shop.example.org"
    assert record.extra.tls_protocol == "1.3"
    # Traefik CLF JSON carries no UA/Referer: absent, never invented.
    assert record.user_agent is None
    assert record.referer_host is None


def test_traefik_ipv6_zero_duration():
    record = parse(lines(TRAEFIK)[1], TRAEFIK_JSON)
    assert isinstance(record, CombinedRecord)
    assert record.client_pseudonym == pseudo("2001:db8::40")
    assert record.request.http_version == "HTTP/2"
    assert record.duration_ms == pytest.approx(0.0)


def test_traefik_rejections():
    raws = lines(TRAEFIK)
    item = parse(raws[2], TRAEFIK_JSON)
    assert isinstance(item, LineRejection) and item.reason == "invalid_status"
    item = parse(raws[3], TRAEFIK_JSON)
    assert isinstance(item, LineRejection) and item.reason == "invalid_timing"
    item = parse(raws[4], TRAEFIK_JSON)
    assert isinstance(item, LineRejection) and item.reason == "invalid_time"
    item = parse(raws[5], TRAEFIK_JSON)
    assert isinstance(item, LineRejection) and item.reason == "malformed_line"


def test_json_bounds_and_types():
    tiny = Limits(max_line_bytes=16)
    item = parse(lines(CADDY)[0], CADDY_JSON, limits=tiny)
    assert isinstance(item, LineRejection) and item.reason == "oversized_line"
    item = parse(b"\xff\xfe{\n", CADDY_JSON)
    assert isinstance(item, LineRejection) and item.reason == "invalid_encoding"
    item = parse(
        b'{"ts": true, "request": {"method": "GET", "uri": "/", "proto": "HTTP/1.1",'
        b' "client_ip": "203.0.113.20"}, "status": 200}\n',
        CADDY_JSON,
    )
    assert isinstance(item, LineRejection) and item.reason == "invalid_time"
    item = parse(b"[1,2]\n", CADDY_JSON)
    assert isinstance(item, LineRejection) and item.reason == "malformed_line"
    with pytest.raises(ValueError):
        parse(lines(CADDY)[0], "nope_json")


def test_json_capture_original_roundtrip():
    record, original = parse(lines(CADDY)[0], CADDY_JSON, capture_original=True)
    assert isinstance(record, CombinedRecord)
    assert original is not None and original.reveal() == "203.0.113.20"
    assert "203.0.113.20" not in repr(record)
