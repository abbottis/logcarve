"""P6 integration tests: MCP tools equal the API, same auth, read-only.

MC-01 every tool returns the same numbers as the matching API call
for the same scope (volatile instants scrubbed); MC-02 the full
negative auth matrix is denied exactly like the API; MC-03 all tools
are annotated read-only and the surface has no mutating tool; MC-04
no model key is configured and chat is never touched. Synthetic
fixtures only; the server runs as a real stdio subprocess.
"""

import asyncio
import json
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from starlette.testclient import TestClient

from app.auth.passwords import hash_password
from app.auth.tokens import create_admin_user, issue_token, revoke_token
from app.db import site_settings
from app.db.database import connect, writer_transaction
from app.db.importer import run_import
from app.db.migrations_runner import migrate
from app.db.sitemaps import record_attempt
from app.ingestion.sources import SourceConfig

ROOT = Path(__file__).resolve().parent.parent.parent

LOG_LINES = (
    '203.0.113.9 - - [28/Oct/2026:12:00:00 +0000] "GET /ok HTTP/1.1"'
    ' 200 100 "-" "TestAgent/1.0"\n'
    '203.0.113.9 - - [28/Oct/2026:12:01:00 +0000] "GET /missing HTTP/1.1"'
    ' 404 100 "-" "TestAgent/1.0"\n'
    '203.0.113.9 - - [28/Oct/2026:12:02:00 +0000] "GET /boom HTTP/1.1"'
    ' 500 100 "-" "TestAgent/1.0"\n'
    '203.0.113.9 - - [28/Oct/2026:12:03:00 +0000] "GET /crawl HTTP/1.1"'
    ' 200 100 "-" "Googlebot/2.1 (+http://www.google.com/bot.html)"\n'
)

WINDOW = {
    "time_from": "2026-10-28T00:00:00+00:00",
    "time_to": "2026-10-29T00:00:00+00:00",
}

VOLATILE_KEYS = {"observation_time", "generated_at", "sent_at"}


def _scrub(value):
    if isinstance(value, dict):
        return {k: _scrub(v) for k, v in value.items() if k not in VOLATILE_KEYS}
    if isinstance(value, list):
        return [_scrub(v) for v in value]
    return value


@pytest.fixture
def mdb(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SESSION_SECRET", "synthetic-test-session-secret")
    monkeypatch.setenv("HMAC_KEY", "synthetic-test-hmac-key")
    monkeypatch.delenv("DEFAULT_TIMEZONE", raising=False)
    monkeypatch.delenv("MODEL_API_KEY", raising=False)
    root = tmp_path / "logs"
    root.mkdir()
    (root / "access.log").write_text(LOG_LINES, encoding="utf-8")
    db = tmp_path / "mcp.sqlite3"
    migrate(db)
    with writer_transaction(db) as conn:
        create_admin_user(conn, username="admin", password_hash=hash_password("s3cret-pw"))
    result = run_import(
        db,
        source=SourceConfig(
            source_id="mcp-src",
            format_id="nginx_combined",
            allowed_root=root,
            relative_path="access.log",
        ),
        site_id="default",
        site_name="s",
        site_hostname="example.org",
        server_type="nginx",
        path_alias="access.log",
        hmac_key=b"p6-integration-hmac-key",
    )
    assert result.status == "completed", result.error_summary
    with writer_transaction(db) as conn:
        _, token = issue_token(conn, name="mcp", site_id="default")
        record_attempt(
            conn,
            site_id="default",
            sitemap_url="https://example.org/sitemap.xml",
            fetched_at="2026-10-28T12:00:00+00:00",
            status="completed",
            error_summary=None,
            paths=("/ok", "/never-requested"),
            truncated=False,
        )
        site_settings.set_many(
            conn,
            "default",
            {"alerts_enabled": "1", "alert_stale_hours": "1"},
        )
    return db, token


def _api_client(db, monkeypatch):
    monkeypatch.setenv("SESSION_SECRET", "synthetic-test-session-secret")
    from app.main import create_app

    client = TestClient(create_app(db_path=db, secure_cookies=False), raise_server_exceptions=False)
    login = client.post("/api/v1/admin/login", json={"username": "admin", "password": "s3cret-pw"})
    assert login.status_code == 200
    return client


def _session(db):
    return stdio_client(
        StdioServerParameters(
            command=sys.executable,
            args=["-m", "app.mcp_server.server", "--db", str(db)],
            cwd=str(ROOT),
        )
    )


async def _call(db, tool, arguments):
    async with _session(db) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        result = await session.call_tool(tool, arguments=arguments)
        assert not result.is_error, result.content
        if result.structured_content is not None:
            return result.structured_content
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        return json.loads(text)


def _mcp(db, tool, arguments):
    return asyncio.run(_call(db, tool, arguments))


def _base_args(token, **extra):
    args = {"token": token, "site_id": "default"}
    args.update(WINDOW)
    args.update(extra)
    return args


def test_tools_equal_api_numbers(mdb, monkeypatch):
    db, token = mdb
    client = _api_client(db, monkeypatch)
    headers = {"Authorization": "Bearer " + token}
    window_qs = "site_id=default&from=2026-10-28T00%3A00%3A00%2B00%3A00&to=2026-10-29T00%3A00%3A00%2B00%3A00"

    cases = [
        ("get_summary", "summary", {}),
        ("get_timeseries", "traffic/timeseries", {}),
        ("get_top_paths", "paths", {}),
        ("get_top_referrers", "referrers", {}),
        ("get_crawlers", "crawlers", {}),
        ("get_security_findings", "security/findings", {}),
        ("query_requests", "requests", {}),
    ]
    for tool, endpoint, extra in cases:
        api = client.get(f"/api/v1/{endpoint}?{window_qs}", headers=headers)
        assert api.status_code == 200, (endpoint, api.text[:300])
        via_mcp = _mcp(db, tool, _base_args(token, **extra))
        assert _scrub(via_mcp) == _scrub(api.json()), tool

    sitemap_api = client.get("/api/v1/sitemap/reconciliation?site_id=default", headers=headers)
    assert sitemap_api.status_code == 200, sitemap_api.text[:300]
    via_mcp = _mcp(db, "get_sitemap_reconciliation", {"token": token, "site_id": "default"})
    assert _scrub(via_mcp) == _scrub(sitemap_api.json())

    states_api = client.get("/api/v1/alerts/states?site_id=default", headers=headers)
    history_api = client.get("/api/v1/alerts/history?site_id=default", headers=headers)
    assert states_api.status_code == 200 and history_api.status_code == 200
    assert _scrub(_mcp(db, "get_alert_states", {"token": token, "site_id": "default"})) == _scrub(
        states_api.json()
    )
    assert _scrub(_mcp(db, "get_alert_history", {"token": token, "site_id": "default"})) == _scrub(
        history_api.json()
    )


def test_negative_auth_matrix_matches_api(mdb, monkeypatch):
    db, token = mdb
    client = _api_client(db, monkeypatch)
    window_qs = "site_id=default&from=2026-10-28T00%3A00%3A00%2B00%3A00&to=2026-10-29T00%3A00%3A00%2B00%3A00"

    async def _error_code(tool, arguments):
        async with _session(db) as (read, write), ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool(tool, arguments=arguments)
            assert result.is_error, (tool, arguments)
            text = "".join(block.text for block in result.content if hasattr(block, "text"))
            for code in (
                "missing_token",
                "invalid_token",
                "insufficient_scope",
                "forbidden_site",
                "forbidden_source",
            ):
                if code in text:
                    return code
            raise AssertionError(f"no known code in: {text[:200]}")

    def _check(tool, arguments):
        return asyncio.run(_error_code(tool, arguments))

    good = _base_args(token)
    assert _check("get_summary", {**good, "token": "lc_bogus-token-value"}) == "invalid_token"
    assert _check("get_summary", {**good, "token": ""}) == "missing_token"
    assert _check("get_summary", {**good, "site_id": "other"}) == "forbidden_site"
    assert _check("get_summary", {**good, "source_id": "no-such-source"}) == "forbidden_source"

    with writer_transaction(db) as conn:
        _, narrow = issue_token(conn, name="narrow", site_id="default", scopes=("other:scope",))
    assert _check("get_summary", _base_args(narrow)) == "insufficient_scope"

    with writer_transaction(db) as conn:
        stored = (
            connect(db, read_only=True)
            .execute("SELECT id FROM api_tokens WHERE name = 'mcp'")
            .fetchone()
        )
    assert stored is not None
    with writer_transaction(db) as conn:
        revoke_token(conn, token_id=stored[0])
    assert _check("get_summary", good) == "invalid_token"

    api = client.get(f"/api/v1/summary?{window_qs}", headers={"Authorization": "Bearer " + token})
    assert api.status_code == 401, api.text[:200]
    assert api.json()["code"] == "invalid_token"


def test_surface_is_read_only(mdb):
    db, _token = mdb

    async def _tools():
        async with _session(db) as (read, write), ClientSession(read, write) as session:
            await session.initialize()
            return await session.list_tools()

    tools = asyncio.run(_tools()).tools
    names = sorted(t.name for t in tools)
    assert names == [
        "get_alert_history",
        "get_alert_states",
        "get_crawlers",
        "get_security_findings",
        "get_sitemap_reconciliation",
        "get_summary",
        "get_timeseries",
        "get_top_paths",
        "get_top_referrers",
        "query_requests",
    ]
    for tool in tools:
        assert tool.annotations is not None, tool.name
        assert tool.annotations.read_only_hint is True, tool.name
    lowered = " ".join(names)
    for verb in ("create", "update", "delete", "import", "write", "grant", "chat"):
        assert verb not in lowered, verb


def test_bad_window_is_safe_error(mdb):
    db, token = mdb

    async def _run():
        async with _session(db) as (read, write), ClientSession(read, write) as session:
            await session.initialize()
            return await session.call_tool(
                "get_summary", arguments={**_base_args(token), "time_from": "bogus"}
            )

    result = asyncio.run(_run())
    assert result.is_error
    text = "".join(block.text for block in result.content if hasattr(block, "text"))
    assert "invalid_request" in text
    assert "SELECT" not in text and "traceback" not in text.lower()
