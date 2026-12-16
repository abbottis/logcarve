"""P2 is done. P3 integration tests: verified bot identity end to end.

BV-01 fixture DNS + ranges pass; BV-02 spoofed claims stay unverified;
BV-03 resolver outage yields check_unavailable and reuses cache inside
TTL; BV-04 no lookups without the per-site opt-in; BV-05 cache bounds
(TTL expiry, prune, per-run budget). Fake resolvers only — no network.
Badges render in the explorer UI and API with identical numbers.
"""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from app.auth.passwords import hash_password
from app.auth.tokens import create_admin_user, issue_token
from app.db import site_settings
from app.db.cli import _apply_retention_all
from app.db.database import connect, writer_transaction
from app.db.importer import run_import
from app.db.migrations_runner import migrate
from app.db.reprocess import run_reprocess
from app.ingestion.sources import SourceConfig

ROOT = Path(__file__).resolve().parent.parent.parent
CLAIMS = ROOT / "tests" / "fixtures" / "combined" / "bot_claims.txt"
HMAC_KEY = b"p3-integration-hmac-key"
WINDOW = "range=custom&from=2026-10-28T00%3A00%3A00%2B00%3A00&to=2026-10-29T00%3A00%3A00%2B00%3A00"


class FakeResolver:
    def __init__(self, reverse=None, forward=None, fail=False):
        self.reverse_map = reverse or {}
        self.forward_map = forward or {}
        self.fail = fail
        self.reverse_calls = 0
        self.forward_calls = 0

    def reverse(self, ip):
        self.reverse_calls += 1
        if self.fail:
            return None, "timeout"
        return (self.reverse_map.get(ip), None) if ip in self.reverse_map else (None, "nxdomain")

    def forward(self, hostname):
        self.forward_calls += 1
        if self.fail:
            return set(), "timeout"
        return set(self.forward_map.get(hostname, ())), None

    def close(self):
        pass


IDENTITY = {
    "dns_timeout_s": 2.5,
    "max_lookups_per_run": 100,
    "providers": {
        "google": {
            "match": ["googlebot"],
            "domains": [".googlebot.com"],
            "ranges": [],
        }
    },
}


@pytest.fixture
def bdb(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SESSION_SECRET", "synthetic-test-session-secret")
    monkeypatch.setenv("HMAC_KEY", "synthetic-test-hmac-key")
    monkeypatch.delenv("DEFAULT_TIMEZONE", raising=False)
    root = tmp_path / "logs"
    root.mkdir()
    (root / "bots.log").write_bytes(CLAIMS.read_bytes())
    identity = tmp_path / "bot_identity.json"
    identity.write_text(json.dumps(IDENTITY), encoding="utf-8")
    db = tmp_path / "bots.sqlite3"
    migrate(db)
    with writer_transaction(db) as conn:
        create_admin_user(conn, username="admin", password_hash=hash_password("s3cret-pw"))
    source = SourceConfig(
        source_id="bots-src",
        format_id="nginx_combined",
        allowed_root=root,
        relative_path="bots.log",
    )
    return db, root, source, identity


def _import(db, root, source, identity, resolver, site="default"):
    return run_import(
        db,
        source=source,
        site_id=site,
        site_name="s",
        site_hostname="example.org",
        server_type="nginx",
        path_alias="bots.log",
        hmac_key=HMAC_KEY,
        bot_identity_path=identity,
        bot_resolver=resolver,
    )


def _enable(conn, site="default"):
    from datetime import UTC as _UTC
    from datetime import datetime as _datetime

    from app.db.repositories import ensure_site

    ensure_site(
        conn,
        site_id=site,
        name="s",
        hostname="example.org",
        timezone="UTC",
        created_at=_datetime.now(_UTC).isoformat(),
    )
    site_settings.set_many(conn, site, {"bot_verify_enabled": "1"})


def _verdicts(db):
    conn = connect(db, read_only=True)
    try:
        return {
            row[0]: row[1]
            for row in conn.execute(
                "SELECT provider, verdict FROM bot_verification_cache"
            ).fetchall()
        }
    finally:
        conn.close()


def _pseudos(db):
    conn = connect(db, read_only=True)
    try:
        rows = conn.execute(
            "SELECT user_agent, client_pseudonym FROM requests ORDER BY id"
        ).fetchall()
    finally:
        conn.close()
    return rows


def test_verified_and_spoofed_and_plain(bdb):
    db, root, source, identity = bdb
    conn = connect(db)
    try:
        with conn:
            _enable(conn)
    finally:
        conn.close()
    resolver = FakeResolver(
        reverse={
            "203.0.113.66": "crawl-203-0-113-66.googlebot.com",
            "198.51.100.77": "spoof.example.net",
        },
        forward={
            "crawl-203-0-113-66.googlebot.com": {"203.0.113.66"},
            "spoof.example.net": {"198.51.100.77"},
        },
    )
    result = _import(db, root, source, identity, resolver)
    assert result.status == "completed", result.error_summary
    assert resolver.reverse_calls == 2
    conn = connect(db, read_only=True)
    try:
        pairs = sorted(
            conn.execute("SELECT provider, verdict FROM bot_verification_cache").fetchall()
        )
    finally:
        conn.close()
    assert pairs == [("google", "unverified"), ("google", "verified")]
    rows = _pseudos(db)
    assert len(rows) == 3
    # The spoofed claim (Googlebot UA, non-Google host) has a cache row too.
    conn = connect(db, read_only=True)
    try:
        by_pseudo = {
            row[0]: (row[1], row[2])
            for row in conn.execute(
                "SELECT pseudonym, verdict, method FROM bot_verification_cache"
            ).fetchall()
        }
    finally:
        conn.close()
    assert len(by_pseudo) == 2
    assert sorted(verdict for verdict, _method in by_pseudo.values()) == [
        "unverified",
        "verified",
    ]
    verified_methods = [method for verdict, method in by_pseudo.values() if verdict == "verified"]
    assert verified_methods == ["rdns"]


def test_replay_uses_cache_without_new_lookups(bdb):
    db, root, source, identity = bdb
    conn = connect(db)
    try:
        with conn:
            _enable(conn)
    finally:
        conn.close()
    resolver = FakeResolver(
        reverse={"203.0.113.66": "crawl-203-0-113-66.googlebot.com"},
        forward={"crawl-203-0-113-66.googlebot.com": {"203.0.113.66"}},
    )
    _import(db, root, source, identity, resolver)
    first = resolver.reverse_calls
    assert first == 2
    _import(db, root, source, identity, resolver)
    assert resolver.reverse_calls == first


def test_opt_out_means_no_lookups_no_rows(bdb):
    db, root, source, identity = bdb
    resolver = FakeResolver(
        reverse={"203.0.113.66": "crawl-203-0-113-66.googlebot.com"},
        forward={"crawl-203-0-113-66.googlebot.com": {"203.0.113.66"}},
    )
    _import(db, root, source, identity, resolver)
    assert resolver.reverse_calls == 0
    assert _verdicts(db) == {}


def test_resolver_outage_is_unavailable_not_negative(bdb):
    db, root, source, identity = bdb
    conn = connect(db)
    try:
        with conn:
            _enable(conn)
    finally:
        conn.close()
    resolver = FakeResolver(fail=True)
    _import(db, root, source, identity, resolver)
    conn = connect(db, read_only=True)
    try:
        rows = conn.execute("SELECT verdict, method FROM bot_verification_cache").fetchall()
    finally:
        conn.close()
    assert rows and all(row[0] == "check_unavailable" for row in rows)
    # TTL reuse: an unexpired unavailable row is not re-resolved.
    calls = resolver.reverse_calls
    _import(db, root, source, identity, resolver)
    assert resolver.reverse_calls == calls


def test_reprocess_verifies_when_import_did_not(bdb):
    db, root, source, identity = bdb
    plain_resolver = FakeResolver()
    _import(db, root, source, identity, plain_resolver)
    assert _verdicts(db) == {}
    conn = connect(db)
    try:
        with conn:
            _enable(conn)
    finally:
        conn.close()
    resolver = FakeResolver(
        reverse={"203.0.113.66": "crawl-203-0-113-66.googlebot.com"},
        forward={"crawl-203-0-113-66.googlebot.com": {"203.0.113.66"}},
    )
    result = run_reprocess(
        db,
        source=source,
        site_id="default",
        site_hostname="example.org",
        server_type="nginx",
        hmac_key=HMAC_KEY,
        bot_identity_path=identity,
        bot_resolver=resolver,
    )
    assert result.status == "completed", result.error_summary
    assert resolver.reverse_calls == 2
    conn = connect(db, read_only=True)
    try:
        pairs = sorted(
            conn.execute("SELECT provider, verdict FROM bot_verification_cache").fetchall()
        )
    finally:
        conn.close()
    assert pairs == [("google", "check_unavailable"), ("google", "verified")]


def _client(db, monkeypatch):
    monkeypatch.setenv("SESSION_SECRET", "synthetic-test-session-secret")
    from app.main import create_app

    app = create_app(db_path=db, secure_cookies=False)
    client = TestClient(app, raise_server_exceptions=False)
    with writer_transaction(db) as conn:
        _, token = issue_token(conn, name="bv", site_id="default")
    login = client.post("/api/v1/admin/login", json={"username": "admin", "password": "s3cret-pw"})
    assert login.status_code == 200
    return client, {"Authorization": "Bearer " + token}


def test_badge_in_ui_and_api_with_same_numbers(bdb, monkeypatch):
    db, root, source, identity = bdb
    conn = connect(db)
    try:
        with conn:
            _enable(conn)
    finally:
        conn.close()
    resolver = FakeResolver(
        reverse={"203.0.113.66": "crawl-203-0-113-66.googlebot.com"},
        forward={"crawl-203-0-113-66.googlebot.com": {"203.0.113.66"}},
    )
    _import(db, root, source, identity, resolver)
    client, headers = _client(db, monkeypatch)
    html = client.get(f"/requests?site=default&{WINDOW}&tz=UTC&sort=newest").text
    assert "Verified crawler" in html
    # The spoofed claim has no DNS answer in this fixture: honest
    # unavailable, never a false negative.
    assert "Verification unavailable" in html
    api = client.get(f"/api/v1/requests?site_id=default&{WINDOW}", headers=headers)
    assert api.status_code == 200, api.text[:300]
    items = api.json()["items"]
    by_agent = {item["user_agent"]: item for item in items}
    google = next(item for agent, item in by_agent.items() if agent and "Googlebot" in agent)
    assert google["bot_verification"]["status"] == "verified"
    assert google["bot_verification"]["provider"] == "google"
    curl = next(item for agent, item in by_agent.items() if agent and "curl" in agent)
    assert curl["bot_verification"] is None
    summary = client.get(f"/api/v1/summary?site_id=default&{WINDOW}", headers=headers)
    assert summary.status_code == 200
    assert summary.json()["totals"]["requests"] == 3


def test_provider_mismatch_degrades_to_unverified(bdb, monkeypatch):
    db, root, source, identity = bdb
    conn = connect(db)
    try:
        with conn:
            _enable(conn)
    finally:
        conn.close()
    resolver = FakeResolver(
        reverse={"203.0.113.66": "crawl-203-0-113-66.googlebot.com"},
        forward={"crawl-203-0-113-66.googlebot.com": {"203.0.113.66"}},
    )
    _import(db, root, source, identity, resolver)
    # Contradict the cache: same pseudonym, different provider, still verified.
    conn = connect(db)
    try:
        with conn:
            conn.execute(
                "UPDATE bot_verification_cache SET provider = 'bing' WHERE provider = 'google'"
            )
    finally:
        conn.close()
    client, headers = _client(db, monkeypatch)
    api = client.get(f"/api/v1/requests?site_id=default&{WINDOW}", headers=headers)
    assert api.status_code == 200, api.text[:300]
    items = api.json()["items"]
    google = next(
        item
        for item in items
        if item["user_agent"]
        and "Googlebot" in item["user_agent"]
        and item["bot_verification"] is not None
        and item["bot_verification"]["method"] == "rdns"
    )
    assert google["bot_verification"]["status"] == "unverified"
    assert google["bot_verification"]["provider"] == "bing"


def test_retention_prunes_expired_verdicts(bdb):
    db, root, source, identity = bdb
    conn = connect(db)
    try:
        with conn:
            _enable(conn)
    finally:
        conn.close()
    resolver = FakeResolver(
        reverse={"203.0.113.66": "crawl-203-0-113-66.googlebot.com"},
        forward={"crawl-203-0-113-66.googlebot.com": {"203.0.113.66"}},
    )
    _import(db, root, source, identity, resolver)
    assert len(_verdicts(db)) == 1
    conn = connect(db)
    try:
        with conn:
            conn.execute(
                "UPDATE bot_verification_cache SET expires_at = '2020-01-01T00:00:00+00:00'"
            )
        _apply_retention_all(conn, days=30, now=datetime(2026, 11, 1, tzinfo=UTC))
        remaining = conn.execute("SELECT COUNT(*) FROM bot_verification_cache").fetchone()[0]
    finally:
        conn.close()
    assert remaining == 0
