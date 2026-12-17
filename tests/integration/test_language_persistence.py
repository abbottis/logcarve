"""Language persistence: the active non-English locale survives navigation.

Regression cover for the report that the header language choice always
fell back to English: side-nav links, canonical URLs and settings
round-trips must carry the active ``lang`` (English stays implicit so
default URLs are unchanged). Synthetic data only; no browser here.
"""

import re
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from app.auth.passwords import hash_password
from app.auth.tokens import create_admin_user
from app.db.database import writer_transaction
from app.db.importer import run_import
from app.db.migrations_runner import migrate
from app.ingestion.sources import SourceConfig
from app.web import locales
from app.web.routes import _lang_query

ROOT = Path(__file__).resolve().parent.parent.parent
WINDOW_QS = "range=custom&from=2026-10-27T00:00:00%2B00:00&to=2026-10-28T00:00:00%2B00:00"
BASE = f"site=default&{WINDOW_QS}&tz=UTC"


def _seed_lines():
    return [
        '198.51.100.21 - - [27/Oct/2026:10:00:00 +0000] "GET /in HTTP/1.1" 200 128 "-" "Browser/1.0"',
        '198.51.100.21 - - [27/Oct/2026:10:05:00 +0000] "GET /mid HTTP/1.1" 200 128 "-" "Browser/1.0"',
    ]


@pytest.fixture
def lang_app(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SESSION_SECRET", "synthetic-test-session-secret")
    monkeypatch.setenv("HMAC_KEY", "synthetic-test-hmac-key")
    monkeypatch.delenv("DEFAULT_TIMEZONE", raising=False)
    root = tmp_path / "logs"
    root.mkdir()
    (root / "access.log").write_text("\n".join(_seed_lines()) + "\n", encoding="utf-8")
    db = tmp_path / "lang.sqlite3"
    migrate(db)
    with writer_transaction(db) as conn:
        create_admin_user(conn, username="admin", password_hash=hash_password("s3cret-pw"))
    run_import(
        db,
        source=SourceConfig(
            source_id="example-combined",
            format_id="nginx_combined",
            allowed_root=root,
            relative_path="access.log",
        ),
        site_id="default",
        site_name="s",
        site_hostname="example.org",
        server_type="nginx",
        path_alias="access.log",
        hmac_key=b"synthetic-test-hmac-key",
    )
    from app.main import create_app

    app = create_app(db_path=db, secure_cookies=False)
    client = TestClient(app, raise_server_exceptions=False)
    login = client.post("/api/v1/admin/login", json={"username": "admin", "password": "s3cret-pw"})
    assert login.status_code == 200
    return client


def _side_nav(html: str) -> str:
    match = re.search(r'<nav id="side-nav".*?</nav>', html, re.DOTALL)
    assert match is not None
    return match.group(0)


def test_lang_query_english_stays_implicit():
    assert locales.current_locale() == "en"
    assert _lang_query() == {}


def test_lang_query_carries_non_english_locale():
    token = locales.set_request_locale("de")
    try:
        assert locales.current_locale() == "de"
        assert _lang_query() == {"lang": "de"}
    finally:
        locales.reset_request_locale(token)
    assert _lang_query() == {}


def test_data_nav_links_keep_german_without_cookie(lang_app):
    response = lang_app.get(f"/?{BASE}&lang=de")
    assert response.status_code == 200, response.text[:400]
    assert '<html lang="de"' in response.text
    nav = _side_nav(response.text)
    assert "lang=de" in nav


def test_data_nav_links_have_no_lang_for_english(lang_app):
    response = lang_app.get(f"/?{BASE}")
    assert response.status_code == 200, response.text[:400]
    assert '<html lang="en"' in response.text
    nav = _side_nav(response.text)
    assert "lang=" not in nav


def test_settings_roundtrip_keeps_german_without_cookie(lang_app):
    response = lang_app.get(f"/settings?{BASE}&lang=de")
    assert response.status_code == 200, response.text[:400]
    assert '<html lang="de"' in response.text
    nav = _side_nav(response.text)
    assert "lang=de" in nav
