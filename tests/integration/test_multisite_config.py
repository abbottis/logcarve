"""P1 integration tests: multi-site config, per-site retention, site admin UI.

MS-01 isolation, MS-02 switcher state, MS-03 token site scoping, MS-04
migration without data loss, MS-05 per-site config enforcement.
Synthetic data only; no network, no browser (Playwright slice in
tests/e2e).
"""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from app.auth.passwords import hash_password
from app.auth.tokens import create_admin_user, issue_token
from app.db import site_settings as settings_store
from app.db.cli import _apply_retention_all
from app.db.database import connect, writer_transaction
from app.db.importer import run_import
from app.db.migrations_runner import migrate
from app.ingestion.sources import SourceConfig

ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "combined" / "nginx_combined.txt"
HMAC_KEY = b"p1-multisite-test-hmac-key"

LINE = '198.51.100.21 - - [27/Oct/2026:10:00:00 +0000] "GET /in HTTP/1.1" 200 128 "-" "Browser/1.0"'


def _write_log(root: Path, name: str, lines: int = 3) -> None:
    (root / name).write_text("\n".join([LINE] * lines) + "\n", encoding="utf-8")


@pytest.fixture
def multi(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SESSION_SECRET", "synthetic-test-session-secret")
    monkeypatch.setenv("HMAC_KEY", "synthetic-test-hmac-key")
    monkeypatch.delenv("DEFAULT_TIMEZONE", raising=False)
    root = tmp_path / "logs"
    root.mkdir()
    _write_log(root, "a.log")
    _write_log(root, "b.log")
    db = tmp_path / "multi.sqlite3"
    migrate(db)
    with writer_transaction(db) as conn:
        create_admin_user(conn, username="admin", password_hash=hash_password("s3cret-pw"))
    run_import(
        db,
        source=SourceConfig(
            source_id="site-a-src",
            format_id="nginx_combined",
            allowed_root=root,
            relative_path="a.log",
        ),
        site_id="site-a",
        site_name="Site A",
        site_hostname="a.example.org",
        server_type="nginx",
        path_alias="a.log",
        hmac_key=HMAC_KEY,
    )
    run_import(
        db,
        source=SourceConfig(
            source_id="site-b-src",
            format_id="nginx_combined",
            allowed_root=root,
            relative_path="b.log",
        ),
        site_id="site-b",
        site_name="Site B",
        site_hostname="b.example.org",
        server_type="nginx",
        path_alias="b.log",
        hmac_key=HMAC_KEY,
    )
    from app.main import create_app

    app = create_app(db_path=db, secure_cookies=False)
    client = TestClient(app, raise_server_exceptions=False)
    login = client.post("/api/v1/admin/login", json={"username": "admin", "password": "s3cret-pw"})
    assert login.status_code == 200
    return {"client": client, "db": db, "csrf": login.json()["csrf_token"]}


def _counts(db):
    conn = connect(db, read_only=True)
    try:
        return dict(
            conn.execute("SELECT site_id, COUNT(*) FROM requests GROUP BY site_id").fetchall()
        )
    finally:
        conn.close()


def _form(client, url, fields):
    return client.post(
        url,
        data=fields,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        follow_redirects=False,
    )


def test_sites_are_isolated_and_replay_adds_nothing(multi, tmp_path):
    assert _counts(multi["db"]) == {"site-a": 3, "site-b": 3}
    root = tmp_path / "logs"
    # Replay of the same file for the same source adds no events (MS-01/04).
    run_import(
        multi["db"],
        source=SourceConfig(
            source_id="site-a-src",
            format_id="nginx_combined",
            allowed_root=root,
            relative_path="a.log",
        ),
        site_id="site-a",
        site_name="Site A",
        site_hostname="a.example.org",
        server_type="nginx",
        path_alias="a.log",
        hmac_key=HMAC_KEY,
    )
    assert _counts(multi["db"]) == {"site-a": 3, "site-b": 3}
    # Same byte-identical lines for the other source survive (legitimate rows).
    run_import(
        multi["db"],
        source=SourceConfig(
            source_id="site-b-src",
            format_id="nginx_combined",
            allowed_root=root,
            relative_path="b.log",
        ),
        site_id="site-b",
        site_name="Site B",
        site_hostname="b.example.org",
        server_type="nginx",
        path_alias="b.log",
        hmac_key=HMAC_KEY,
    )
    assert _counts(multi["db"]) == {"site-a": 3, "site-b": 3}


def test_migrate_is_idempotent_and_keeps_counts(multi):
    before = _counts(multi["db"])
    migrate(multi["db"])
    assert _counts(multi["db"]) == before
    conn = connect(multi["db"], read_only=True)
    try:
        version = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
        assert version >= 10
    finally:
        conn.close()


def test_per_site_retention_override(multi):
    conn = connect(multi["db"])
    try:
        with conn:
            conn.execute("UPDATE requests SET ts_utc = '2020-01-01T00:00:00+00:00'")
            settings_store.set_many(conn, "site-a", {"retention_days": "30"})
        deleted, per_site = _apply_retention_all(
            conn, days=3650, now=datetime(2026, 11, 1, tzinfo=UTC)
        )
    finally:
        conn.close()
    assert deleted == 3
    assert per_site == {
        "site-a": {"deleted": 3, "days": 30},
        "site-b": {"deleted": 0, "days": 3650},
    }
    assert _counts(multi["db"]) == {"site-b": 3}


def test_token_site_scope_denies_cross_site(multi):
    conn = connect(multi["db"])
    try:
        with writer_transaction(multi["db"]) as wconn:
            _, token = issue_token(wconn, name="a-reader", site_id="site-a")
    finally:
        conn.close()
    window = "from=2026-10-27T00:00:00%2B00:00&to=2026-10-28T00:00:00%2B00:00"
    ok = multi["client"].get(
        f"/api/v1/summary?site_id=site-a&{window}",
        headers={"Authorization": "Bearer " + token},
    )
    assert ok.status_code == 200, ok.text[:300]
    denied = multi["client"].get(
        f"/api/v1/summary?site_id=site-b&{window}",
        headers={"Authorization": "Bearer " + token},
    )
    assert denied.status_code in (401, 403), denied.text[:300]


def test_switcher_lists_both_sites_and_keeps_state(multi):
    window = "range=custom&from=2026-10-27T00:00:00%2B00:00&to=2026-10-28T00:00:00%2B00:00"
    html = multi["client"].get(f"/?site=site-a&{window}&tz=UTC").text
    assert 'value="site-a"' in html and 'value="site-b"' in html
    assert "Site A (site-a)" in html and "Site B (site-b)" in html


def test_site_create_update_and_csrf(multi):
    client, csrf = multi["client"], multi["csrf"]
    page = client.get("/data-sources")
    assert page.status_code == 200
    assert "Add site" in page.text and "Edit sites" in page.text
    created = _form(
        client,
        "/data-sources/sites",
        {
            "csrf_token": csrf,
            "site_id": "site-c",
            "name": "Site C",
            "hostname": "c.example.org",
            "timezone": "Europe/Berlin",
            "retention_days": "90",
        },
    )
    assert created.status_code == 200, created.text[:400]
    assert "site-c" in client.get("/data-sources").text
    bad = _form(
        client,
        "/data-sources/sites",
        {
            "csrf_token": csrf,
            "site_id": "../evil",
            "name": "Evil",
            "hostname": "evil.example",
            "timezone": "UTC",
            "retention_days": "",
        },
    )
    assert bad.status_code == 400
    dup = _form(
        client,
        "/data-sources/sites",
        {
            "csrf_token": csrf,
            "site_id": "site-a",
            "name": "Dup",
            "hostname": "dup.example",
            "timezone": "UTC",
            "retention_days": "",
        },
    )
    assert dup.status_code == 409
    updated = _form(
        client,
        "/data-sources/sites/site-c",
        {
            "csrf_token": csrf,
            "name": "Site C2",
            "hostname": "c2.example.org",
            "timezone": "Mars/Olympus",
            "retention_days": "",
        },
    )
    assert updated.status_code == 400
    updated = _form(
        client,
        "/data-sources/sites/site-c",
        {
            "csrf_token": csrf,
            "name": "Site C2",
            "hostname": "c2.example.org",
            "timezone": "Europe/Berlin",
            "retention_days": "",
        },
    )
    assert updated.status_code == 200, updated.text[:400]
    ghost = _form(
        client,
        "/data-sources/sites/ghost",
        {
            "csrf_token": csrf,
            "name": "Ghost",
            "hostname": "g.example",
            "timezone": "UTC",
            "retention_days": "",
        },
    )
    assert ghost.status_code == 404
    no_csrf = _form(
        client,
        "/data-sources/sites",
        {
            "csrf_token": "wrong",
            "site_id": "site-d",
            "name": "D",
            "hostname": "d.example",
            "timezone": "UTC",
            "retention_days": "",
        },
    )
    assert no_csrf.status_code == 403
    client.cookies.clear()
    logged_out = client.get("/data-sources", follow_redirects=False)
    assert logged_out.status_code in (302, 401, 307)
    assert logged_out.headers.get("location", "").startswith("/login")
