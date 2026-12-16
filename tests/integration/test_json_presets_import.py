"""P2a integration tests: JSON presets import, replay and autodetect.

JF-01/JF-02 import accounting, JF-04 replay identity, autodetect
resolution and deterministic API numbers over JSON-imported rows.
Synthetic fixtures only.
"""

from pathlib import Path

import pytest
from starlette.testclient import TestClient

from app.auth.passwords import hash_password
from app.auth.tokens import create_admin_user
from app.db.database import connect
from app.db.importer import run_import
from app.db.migrations_runner import migrate
from app.ingestion.autodetect import detect_lines
from app.ingestion.sources import SourceConfig

ROOT = Path(__file__).resolve().parent.parent.parent
CADDY = ROOT / "tests" / "fixtures" / "json" / "caddy.jsonl"
TRAEFIK = ROOT / "tests" / "fixtures" / "json" / "traefik.jsonl"
HMAC_KEY = b"p2a-integration-hmac-key"
FROM = "from=2026-10-28T00%3A00%3A00%2B00%3A00"
TO = "to=2026-10-29T00%3A00%3A00%2B00%3A00"


@pytest.fixture
def jdb(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SESSION_SECRET", "synthetic-test-session-secret")
    monkeypatch.setenv("HMAC_KEY", "synthetic-test-hmac-key")
    monkeypatch.delenv("DEFAULT_TIMEZONE", raising=False)
    root = tmp_path / "logs"
    root.mkdir()
    (root / "caddy.jsonl").write_bytes(CADDY.read_bytes())
    (root / "traefik.jsonl").write_bytes(TRAEFIK.read_bytes())
    db = tmp_path / "json.sqlite3"
    migrate(db)
    from app.db.database import writer_transaction

    with writer_transaction(db) as conn:
        create_admin_user(conn, username="admin", password_hash=hash_password("s3cret-pw"))
    for source_id, name in (("caddy-src", "caddy.jsonl"), ("traefik-src", "traefik.jsonl")):
        result = run_import(
            db,
            source=SourceConfig(
                source_id=source_id,
                format_id="caddy_json" if "caddy" in name else "traefik_json",
                allowed_root=root,
                relative_path=name,
            ),
            site_id="default",
            site_name="s",
            site_hostname="example.org",
            server_type="nginx" if "caddy" in name else "traefik",
            path_alias=name,
            hmac_key=HMAC_KEY,
        )
        assert result.status == "completed", result.error_summary
    return db, root


def _counts(db):
    conn = connect(db, read_only=True)
    try:
        return dict(
            conn.execute("SELECT format_id, COUNT(*) FROM requests GROUP BY format_id").fetchall()
        )
    finally:
        conn.close()


def test_json_import_accounting(jdb):
    db, _root = jdb
    # 3 valid Caddy lines (4 rejections), 2 valid Traefik lines (4 rejections).
    assert _counts(db) == {"caddy_json": 3, "traefik_json": 2}
    conn = connect(db, read_only=True)
    try:
        rejected = dict(
            conn.execute("SELECT status, COUNT(*) FROM imports GROUP BY status").fetchall()
        )
        assert rejected == {"completed": 2}
        totals = conn.execute(
            "SELECT SUM(lines_accepted), SUM(lines_rejected) FROM imports"
        ).fetchone()
        assert (totals[0], totals[1]) == (5, 8)
    finally:
        conn.close()


def test_json_replay_adds_nothing(jdb):
    db, root = jdb
    before = _counts(db)
    run_import(
        db,
        source=SourceConfig(
            source_id="caddy-src",
            format_id="caddy_json",
            allowed_root=root,
            relative_path="caddy.jsonl",
        ),
        site_id="default",
        site_name="s",
        site_hostname="example.org",
        server_type="nginx",
        path_alias="caddy.jsonl",
        hmac_key=HMAC_KEY,
    )
    assert _counts(db) == before


def test_autodetect_resolves_json_presets():
    caddy_lines = CADDY.read_bytes().splitlines(keepends=True)
    result = detect_lines([line for line in caddy_lines if line.strip()][:3])
    assert result.format_id == "caddy_json"
    assert result.ambiguous is False
    traefik_lines = TRAEFIK.read_bytes().splitlines(keepends=True)
    result = detect_lines([line for line in traefik_lines if line.strip()][:2])
    assert result.format_id == "traefik_json"
    assert result.ambiguous is False


def test_json_rows_in_deterministic_api(jdb, monkeypatch):
    db, _root = jdb
    monkeypatch.setenv("SESSION_SECRET", "synthetic-test-session-secret")
    from app.db.database import writer_transaction
    from app.auth.tokens import issue_token
    from app.main import create_app

    with writer_transaction(db) as conn:
        _, token = issue_token(conn, name="json-reader", site_id="default")
    client = TestClient(create_app(db_path=db, secure_cookies=False), raise_server_exceptions=False)
    headers = {"Authorization": "Bearer " + token}
    api = client.get(f"/api/v1/summary?site_id=default&{FROM}&{TO}", headers=headers)
    assert api.status_code == 200, api.text[:300]
    body = api.json()
    assert body["site_id"] == "default"
    assert body["totals"]["requests"] == 5
    errors = client.get(f"/api/v1/errors?site_id=default&{FROM}&{TO}", headers=headers)
    assert errors.status_code == 200, errors.text[:300]
    items = errors.json()["items"]
    by_status: dict[int, int] = {}
    for item in items:
        by_status[item["status"]] = by_status.get(item["status"], 0) + item["requests"]
    assert by_status.get(500) == 1
    assert by_status.get(404) == 1
