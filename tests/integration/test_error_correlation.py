"""P2b integration tests: error import, candidates, privacy, retention.

JF-05: 5xx requests link to window-matched error entries; no error log
configured never blocks; messages stay out of the API/exports. Synthetic
fixtures only.
"""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from app.auth.passwords import hash_password
from app.auth.tokens import create_admin_user, issue_token
from app.db import error_importer
from app.db.cli import _apply_retention_all
from app.db.cli import main as cli_main
from app.db.database import connect, writer_transaction
from app.db.importer import run_import
from app.db.migrations_runner import migrate
from app.ingestion.sources import SourceConfig

ROOT = Path(__file__).resolve().parent.parent.parent
TRAEFIK = ROOT / "tests" / "fixtures" / "json" / "traefik.jsonl"
ERRORS = ROOT / "tests" / "fixtures" / "json" / "errors.jsonl"
HMAC_KEY = b"p2b-integration-hmac-key"
WINDOW = "range=custom&from=2026-10-28T00%3A00%3A00%2B00%3A00&to=2026-10-29T00%3A00%3A00%2B00%3A00"


@pytest.fixture
def edb(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SESSION_SECRET", "synthetic-test-session-secret")
    monkeypatch.setenv("HMAC_KEY", "synthetic-test-hmac-key")
    monkeypatch.delenv("DEFAULT_TIMEZONE", raising=False)
    root = tmp_path / "logs"
    root.mkdir()
    (root / "traefik.jsonl").write_bytes(TRAEFIK.read_bytes())
    (root / "errors.jsonl").write_bytes(ERRORS.read_bytes())
    db = tmp_path / "errors.sqlite3"
    migrate(db)
    with writer_transaction(db) as conn:
        create_admin_user(conn, username="admin", password_hash=hash_password("s3cret-pw"))
    run_import(
        db,
        source=SourceConfig(
            source_id="traefik-src",
            format_id="traefik_json",
            allowed_root=root,
            relative_path="traefik.jsonl",
        ),
        site_id="default",
        site_name="s",
        site_hostname="example.org",
        server_type="traefik",
        path_alias="traefik.jsonl",
        hmac_key=HMAC_KEY,
    )
    return db, root


def _import_errors(db, root):
    return error_importer.run_error_import(
        db,
        allowed_root=root,
        relative_path="errors.jsonl",
        site_id="default",
        source_id="traefik-src",
    )


def test_error_import_accounting_and_replay(edb):
    db, root = edb
    result = _import_errors(db, root)
    assert (result.lines_total, result.lines_accepted, result.lines_rejected) == (5, 3, 2)
    assert result.records_inserted == 3
    again = _import_errors(db, root)
    assert again.records_inserted == 0
    assert (again.lines_accepted, again.lines_rejected) == (3, 2)


def test_error_import_rejects_foreign_source_and_path(edb, tmp_path):
    from app.db.repositories import SourceBindingError

    db, root = edb
    with pytest.raises(SourceBindingError):
        error_importer.run_error_import(
            db,
            allowed_root=root,
            relative_path="errors.jsonl",
            site_id="default",
            source_id="ghost-src",
        )
    with pytest.raises(SourceBindingError):
        error_importer.run_error_import(
            db,
            allowed_root=root,
            relative_path="../outside.jsonl",
            site_id="default",
            source_id="traefik-src",
        )
    assert (
        cli_main(
            [
                "--db",
                str(db),
                "import-errors",
                "--source-id",
                "traefik-src",
                "--site-id",
                "default",
                "--root",
                str(root),
                "--path",
                "errors.jsonl",
            ]
        )
        == 0
    )


def test_candidates_match_window_and_mask_secrets(edb, monkeypatch):
    from app.analytics import queries

    db, root = edb
    _import_errors(db, root)
    conn = connect(db, read_only=True)
    try:
        hits = queries.related_error_candidates(
            conn, site_id="default", ts_utc="2026-10-28T10:15:32.5+00:00"
        )
    finally:
        conn.close()
    assert [hit["level"] for hit in hits] == ["error", "warning"]
    assert "upstream prematurely closed connection" in hits[0]["message"]
    assert "hunter2" not in hits[1]["message"]
    conn = connect(db, read_only=True)
    try:
        far = queries.related_error_candidates(
            conn, site_id="default", ts_utc="2026-10-28T11:15:32.5+00:00"
        )
        assert far == []
    finally:
        conn.close()


def _client(db, monkeypatch):
    monkeypatch.setenv("SESSION_SECRET", "synthetic-test-session-secret")
    from app.main import create_app

    app = create_app(db_path=db, secure_cookies=False)
    client = TestClient(app, raise_server_exceptions=False)
    with writer_transaction(db) as conn:
        _, token = issue_token(conn, name="e2e", site_id="default")
    login = client.post("/api/v1/admin/login", json={"username": "admin", "password": "s3cret-pw"})
    assert login.status_code == 200
    return client, {"Authorization": "Bearer " + token}


def test_explorer_detail_shows_candidates_and_api_stays_clean(edb, monkeypatch):
    db, root = edb
    _import_errors(db, root)
    client, headers = _client(db, monkeypatch)
    html = client.get(f"/requests?site=default&{WINDOW}&tz=UTC&sort=newest").text
    assert "Related error entries" in html
    assert "upstream prematurely closed connection" in html
    assert "late error outside the correlation window" not in html
    assert "hunter2" not in html
    api = client.get(f"/api/v1/requests?site_id=default&{WINDOW}", headers=headers)
    assert api.status_code == 200, api.text[:300]
    assert "upstream prematurely closed connection" not in api.text
    assert "password" not in api.text


def test_no_error_log_never_blocks(edb, monkeypatch):
    from app.analytics import queries

    db, _root = edb
    conn = connect(db, read_only=True)
    try:
        assert (
            queries.related_error_candidates(
                conn, site_id="default", ts_utc="2026-10-28T10:15:32.5+00:00"
            )
            == []
        )
    finally:
        conn.close()
    client, _headers = _client(db, monkeypatch)
    html = client.get(f"/requests?site=default&{WINDOW}&tz=UTC&sort=newest")
    assert html.status_code == 200
    assert "Related error entries" not in html.text


def test_retention_clears_old_error_events(edb):
    from app.db import site_settings

    db, root = edb
    _import_errors(db, root)
    conn = connect(db)
    try:
        with conn:
            conn.execute("UPDATE error_events SET ts_utc = '2020-01-01T00:00:00+00:00'")
            site_settings.set_many(conn, "default", {"retention_days": "30"})
        deleted, _per_site = _apply_retention_all(
            conn, days=3650, now=datetime(2026, 11, 1, tzinfo=UTC)
        )
        remaining = conn.execute("SELECT COUNT(*) FROM error_events").fetchone()[0]
    finally:
        conn.close()
    assert remaining == 0
    assert deleted >= 3
