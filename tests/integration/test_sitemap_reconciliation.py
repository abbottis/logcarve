"""P4 integration tests: sitemap reconciliation end to end.

SM-01 no snapshot means no claims (empty report, snapshot None);
SM-02 seeded snapshot yields never/missing/error/redirect buckets;
SM-03 the API returns the same numbers as the service layer; SM-04
the web page renders the same buckets; SM-05 an explicit refresh via
a stubbed fetch stores a snapshot; SM-06 refresh without opt-in or
without a URL is rejected. Synthetic fixtures only; the only network
seam (fetch) is stubbed, never opened.
"""

from datetime import UTC, datetime

import pytest
from starlette.testclient import TestClient

from app.analytics import service
from app.auth.passwords import hash_password
from app.auth.tokens import create_admin_user, issue_token
from app.db import site_settings, sitemaps
from app.db.database import connect, writer_transaction
from app.db.importer import run_import
from app.db.migrations_runner import migrate
from app.ingestion.sitemap import FetchedSitemap
from app.ingestion.sources import SourceConfig

LOG_LINES = (
    '203.0.113.9 - - [28/Oct/2026:12:00:00 +0000] "GET /in-sitemap-ok HTTP/1.1"'
    ' 200 100 "-" "TestAgent/1.0"\n'
    '203.0.113.9 - - [28/Oct/2026:12:01:00 +0000] "GET /only-logged HTTP/1.1"'
    ' 200 100 "-" "TestAgent/1.0"\n'
    '203.0.113.9 - - [28/Oct/2026:12:02:00 +0000] "GET /in-sitemap-broken HTTP/1.1"'
    ' 500 100 "-" "TestAgent/1.0"\n'
    '203.0.113.9 - - [28/Oct/2026:12:03:00 +0000] "GET /in-sitemap-moved HTTP/1.1"'
    ' 301 100 "-" "TestAgent/1.0"\n'
)

SNAPSHOT_PATHS = (
    "/in-sitemap-ok",
    "/in-sitemap-broken",
    "/in-sitemap-moved",
    "/never-requested",
)

HMAC_KEY = b"p4-integration-hmac-key"


@pytest.fixture
def sdb(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SESSION_SECRET", "synthetic-test-session-secret")
    monkeypatch.setenv("HMAC_KEY", "synthetic-test-hmac-key")
    monkeypatch.delenv("DEFAULT_TIMEZONE", raising=False)
    root = tmp_path / "logs"
    root.mkdir()
    (root / "access.log").write_text(LOG_LINES, encoding="utf-8")
    db = tmp_path / "sitemap.sqlite3"
    migrate(db)
    with writer_transaction(db) as conn:
        create_admin_user(conn, username="admin", password_hash=hash_password("s3cret-pw"))
    result = run_import(
        db,
        source=SourceConfig(
            source_id="sm-src",
            format_id="nginx_combined",
            allowed_root=root,
            relative_path="access.log",
        ),
        site_id="default",
        site_name="s",
        site_hostname="example.org",
        server_type="nginx",
        path_alias="access.log",
        hmac_key=HMAC_KEY,
    )
    assert result.status == "completed", result.error_summary
    return db


def _snapshot(db, paths=SNAPSHOT_PATHS):
    with writer_transaction(db) as conn:
        sitemaps.record_attempt(
            conn,
            site_id="default",
            sitemap_url="https://example.org/sitemap.xml",
            fetched_at=datetime.now(UTC).isoformat(),
            status="completed",
            error_summary=None,
            paths=paths,
            truncated=False,
        )


def _service_report(db):
    conn = connect(db, read_only=True)
    try:
        return service.reconcile_sitemap(conn, "default", [])
    finally:
        conn.close()


def _client(db, monkeypatch):
    monkeypatch.setenv("SESSION_SECRET", "synthetic-test-session-secret")
    from app.main import create_app

    app = create_app(db_path=db, secure_cookies=False)
    client = TestClient(app, raise_server_exceptions=False)
    with writer_transaction(db) as conn:
        _, token = issue_token(conn, name="sm", site_id="default")
    login = client.post("/api/v1/admin/login", json={"username": "admin", "password": "s3cret-pw"})
    assert login.status_code == 200
    return client, {"Authorization": "Bearer " + token}, login.json()["csrf_token"]


def test_no_snapshot_means_no_claims(sdb):
    report = _service_report(sdb)
    assert report["snapshot"] is None
    assert report["never_crawled"] == []
    assert report["never_crawled_total"] == 0
    assert report["missing_from_sitemap"] == []
    assert report["missing_from_sitemap_total"] == 0
    assert report["error_paths"] == []
    assert report["redirect_paths"] == []
    assert report["coverage"]["sitemap_urls"] == 0


def test_seeded_snapshot_reconciles_buckets(sdb):
    _snapshot(sdb)
    report = _service_report(sdb)
    assert report["snapshot"] is not None
    assert report["never_crawled"] == ["/never-requested"]
    assert report["never_crawled_total"] == 1
    assert report["never_crawled_truncated"] is False
    assert report["missing_from_sitemap"] == ["/only-logged"]
    assert report["missing_from_sitemap_total"] == 1
    assert [entry["path"] for entry in report["error_paths"]] == ["/in-sitemap-broken"]
    assert report["error_paths"][0]["latest_status"] == 500
    assert [entry["path"] for entry in report["redirect_paths"]] == ["/in-sitemap-moved"]
    assert report["redirect_paths"][0]["latest_status"] == 301
    assert report["coverage"]["sitemap_urls"] == 4
    assert report["coverage"]["logged_paths"] == 4
    assert report["coverage"]["window"] == "all imported data for the site"


def test_api_returns_service_numbers(sdb, monkeypatch):
    _snapshot(sdb)
    expected = _service_report(sdb)
    client, headers, _csrf = _client(sdb, monkeypatch)
    response = client.get("/api/v1/sitemap/reconciliation?site_id=default", headers=headers)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["site_id"] == "default"
    assert body["never_crawled"] == expected["never_crawled"]
    assert body["missing_from_sitemap"] == expected["missing_from_sitemap"]
    assert body["error_paths"] == expected["error_paths"]
    assert body["redirect_paths"] == expected["redirect_paths"]
    assert body["coverage"] == expected["coverage"]


def test_web_page_renders_buckets(sdb, monkeypatch):
    _snapshot(sdb)
    client, _headers, _csrf = _client(sdb, monkeypatch)
    html = client.get("/sitemap?site=default").text
    assert "/never-requested" in html
    assert "/only-logged" in html
    assert "/in-sitemap-broken" in html


def test_refresh_stores_snapshot_with_stubbed_fetch(sdb, monkeypatch):
    import app.ingestion.sitemap as sm_module

    with writer_transaction(sdb) as conn:
        site_settings.set_many(
            conn,
            "default",
            {"sitemap_enabled": "1", "sitemap_url": "https://example.org/sitemap.xml"},
        )
    monkeypatch.setattr(
        sm_module,
        "fetch_sitemap",
        lambda url: FetchedSitemap(url=url, paths=SNAPSHOT_PATHS, truncated=False),
    )
    client, _headers, csrf = _client(sdb, monkeypatch)
    response = client.post("/sitemap/refresh?site=default", data={"csrf_token": csrf})
    assert response.status_code == 200, response.text
    assert "/never-requested" in response.text
    conn = connect(sdb, read_only=True)
    try:
        snapshot = sitemaps.latest_snapshot(conn, "default")
    finally:
        conn.close()
    assert snapshot is not None
    assert snapshot["url_count"] == 4


def test_refresh_rejected_without_opt_in(sdb, monkeypatch):
    client, _headers, csrf = _client(sdb, monkeypatch)
    response = client.post("/sitemap/refresh?site=default", data={"csrf_token": csrf})
    assert response.status_code == 400, response.text


def test_failed_refresh_stores_failed_row(sdb, monkeypatch):
    import app.ingestion.sitemap as sm_module
    from app.ingestion.sitemap import SitemapError

    with writer_transaction(sdb) as conn:
        site_settings.set_many(
            conn,
            "default",
            {"sitemap_enabled": "1", "sitemap_url": "https://example.org/sitemap.xml"},
        )

    def _boom(url):
        raise SitemapError("connect_failed")

    monkeypatch.setattr(sm_module, "fetch_sitemap", _boom)
    client, _headers, csrf = _client(sdb, monkeypatch)
    response = client.post("/sitemap/refresh?site=default", data={"csrf_token": csrf})
    assert response.status_code == 502, response.text
    report = _service_report(sdb)
    assert report["snapshot"] is None
    assert report["never_crawled"] == []
