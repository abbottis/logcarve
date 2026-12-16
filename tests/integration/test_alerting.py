"""P5 integration tests: alerting end to end with synthetic fixtures.

AL-01 boundary firing on hand-counted fixtures; AL-02 baseline windows
stated in the report; AL-03 stale data fires only after an import
exists; AL-04 webhook capture proves signed, minimized payloads with
no forbidden data; AL-05 delivery failure is recorded, never raised;
AL-06 digest numbers equal the dashboard summary for the same window.
No network (capture transport), no model key, chat never touched.
"""

import json
from datetime import UTC, datetime, timedelta

import pytest
from starlette.testclient import TestClient

from app.analytics import service
from app.analytics.contracts import AnalyticsFilter, TimeWindow
from app.auth.passwords import hash_password
from app.auth.tokens import create_admin_user, issue_token
from app.db import site_settings
from app.db.cli import main as cli_main
from app.db.database import connect, writer_transaction
from app.db.importer import run_import
from app.db.migrations_runner import migrate
from app.ingestion.sources import SourceConfig
from app.notify import coordinator
from app.notify import webhook as webhook_module

HMAC_KEY = b"p5-integration-hmac-key"
SECRET = "p5-webhook-secret-16"


def _log_lines(now):
    stamp = now.strftime("%d/%b/%Y:%H:%M:%S +0000")
    lines = []
    for i in range(10):
        lines.append(
            f'203.0.113.9 - - [{stamp}] "GET /boom-{i} HTTP/1.1" 500 100 "-" "TestAgent/1.0"\n'
        )
    for i in range(90):
        lines.append(
            f'203.0.113.9 - - [{stamp}] "GET /ok-{i} HTTP/1.1" 200 100 "-" "TestAgent/1.0"\n'
        )
    return "".join(lines)


@pytest.fixture
def adb(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SESSION_SECRET", "synthetic-test-session-secret")
    monkeypatch.setenv("HMAC_KEY", "synthetic-test-hmac-key")
    monkeypatch.delenv("DEFAULT_TIMEZONE", raising=False)
    monkeypatch.delenv("MODEL_API_KEY", raising=False)
    root = tmp_path / "logs"
    root.mkdir()
    now = datetime.now(UTC).replace(microsecond=0)
    # Rows sit a minute inside the recent window: the half-open
    # [now-60m, now) evaluation window excludes rows stamped exactly
    # at the tick instant.
    (root / "access.log").write_text(_log_lines(now - timedelta(minutes=1)), encoding="utf-8")
    db = tmp_path / "alerts.sqlite3"
    migrate(db)
    with writer_transaction(db) as conn:
        create_admin_user(conn, username="admin", password_hash=hash_password("s3cret-pw"))
    result = run_import(
        db,
        source=SourceConfig(
            source_id="alerts-src",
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
    with writer_transaction(db) as conn:
        site_settings.set_many(
            conn,
            "default",
            {
                "alerts_enabled": "1",
                "alert_webhook_url": "https://hooks.example.test/logcarve",
                "alert_webhook_secret": SECRET,
                "alert_error_rate_pct": "5",
                "alert_404_count": "50",
                "alert_stale_hours": "24",
                "alert_digest_enabled": "1",
            },
        )
    return db, now


def _client(db, monkeypatch):
    monkeypatch.setenv("SESSION_SECRET", "synthetic-test-session-secret")
    from app.main import create_app

    app = create_app(db_path=db, secure_cookies=False)
    client = TestClient(app, raise_server_exceptions=False)
    with writer_transaction(db) as conn:
        _, token = issue_token(conn, name="al", site_id="default")
    login = client.post("/api/v1/admin/login", json={"username": "admin", "password": "s3cret-pw"})
    assert login.status_code == 200
    return client, {"Authorization": "Bearer " + token}, login.json()["csrf_token"]


def test_error_rate_fires_and_api_matches_service(adb, monkeypatch):
    db, now = adb
    sent = []
    with writer_transaction(db) as conn:
        report = coordinator.run_evaluation(
            conn,
            "default",
            [],
            now=now,
            transport=lambda u, b, h: (sent.append((u, b, h)), (True, None))[1],
        )
    assert report["enabled"] is True
    transition = next(t for t in report["transitions"] if t["rule_id"] == "error_rate")
    assert transition["state"] == "new"
    assert transition["notified"] is True
    assert len(sent) == 1
    url, body, headers = sent[0]
    assert url == "https://hooks.example.test/logcarve"
    payload = json.loads(body)
    assert payload["type"] == "alert"
    assert payload["rule_id"] == "error_rate"
    assert payload["current"]["error_rate_pct"] == 10.0
    assert "baseline" in payload and "window" in payload["baseline"]
    text = body.decode("utf-8")
    for forbidden in ("203.0.113.9", SECRET, "pseudonym", "TestAgent", "?"):
        assert forbidden not in text, forbidden
    assert webhook_module.verify_signature(SECRET, body, headers["X-LogCarve-Signature"])

    client, headers_auth, _csrf = _client(db, monkeypatch)
    states = client.get("/api/v1/alerts/states?site_id=default", headers=headers_auth)
    assert states.status_code == 200, states.text
    open_states = states.json()["states"]
    assert [s["rule_id"] for s in open_states] == ["error_rate"]
    assert open_states[0]["state"] == "new"
    history = client.get("/api/v1/alerts/history?site_id=default", headers=headers_auth)
    assert history.status_code == 200, history.text
    kinds = [e["kind"] for e in history.json()["events"]]
    assert "fired" in kinds


def test_web_page_renders_state_and_evaluate_action(adb, monkeypatch):
    db, _now = adb
    client, _headers_auth, csrf = _client(db, monkeypatch)
    html = client.get("/alerts?site=default").text
    assert "Open alerts" in html
    assert "No open alerts." in html
    response = client.post("/alerts/evaluate?site=default", data={"csrf_token": csrf})
    assert response.status_code == 200, response.text
    assert "Error-rate spike" in response.text
    assert "No open alerts." not in response.text


def test_delivery_failure_recorded_never_raised(adb, monkeypatch):
    db, now = adb
    with writer_transaction(db) as conn:
        report = coordinator.run_evaluation(
            conn,
            "default",
            [],
            now=now,
            transport=lambda u, b, h: (False, "connect_failed"),
        )
    transition = next(t for t in report["transitions"] if t["rule_id"] == "error_rate")
    assert transition["notified"] is False
    conn = connect(db, read_only=True)
    try:
        kinds = [
            row[0]
            for row in conn.execute(
                "SELECT kind FROM alert_events WHERE site_id = 'default' ORDER BY id"
            ).fetchall()
        ]
    finally:
        conn.close()
    assert "fired" in kinds
    assert "notify_failed" in kinds


def test_digest_equals_dashboard_summary(adb):
    db, now = adb
    sent = []

    def _capture(url, body, headers):
        sent.append((url, body, headers))
        return True, None

    with writer_transaction(db) as conn:
        result = coordinator.run_digest(conn, "default", [], now=now, transport=_capture)
    assert result["enabled"] is True
    assert result["delivered"] is True
    assert len(sent) == 1
    payload = json.loads(sent[0][1])
    assert payload["type"] == "digest"
    assert payload["window"]["time_to"] == now.isoformat()
    time_from = datetime.fromisoformat(payload["window"]["time_from"])
    assert time_from == now - timedelta(hours=24)
    filt = AnalyticsFilter(
        site_id="default",
        window=TimeWindow(time_from=time_from, time_to=now),
    )
    conn = connect(db, read_only=True)
    try:
        expected = service.summarize(conn, filt, [], observation_time=now)
    finally:
        conn.close()
    assert payload["dashboard"] == expected
    text = sent[0][1].decode("utf-8")
    for forbidden in ("203.0.113.9", SECRET, "TestAgent"):
        assert forbidden not in text, forbidden


def test_edit_keeps_webhook_secret_when_field_empty(adb, monkeypatch):
    from app.db import site_settings as _site_settings

    db, _now = adb
    client, _headers, csrf = _client(db, monkeypatch)
    response = client.post(
        "/data-sources/sites/default",
        data={
            "csrf_token": csrf,
            "name": "s",
            "hostname": "example.org",
            "timezone": "UTC",
            "retention_days": "",
            "sitemap_enabled": "0",
            "sitemap_url": "",
            "alerts_enabled": "1",
            "alert_webhook_url": "https://hooks.example.test/logcarve",
            "alert_webhook_secret": "",
            "alert_error_rate_pct": "5",
            "alert_404_count": "50",
            "alert_stale_hours": "24",
            "alert_digest_enabled": "1",
        },
    )
    assert response.status_code == 200, response.text
    conn = connect(db, read_only=True)
    try:
        kept = _site_settings.get_all(conn, "default")["alert_webhook_secret"]
    finally:
        conn.close()
    # The edit form never renders the secret, so an empty field must
    # keep the stored value instead of wiping it.
    assert kept == SECRET


def test_cli_tick_offline_without_webhook(adb, capsys, monkeypatch):
    db, _now = adb
    monkeypatch.chdir(db.parent)
    with writer_transaction(db) as conn:
        site_settings.set_many(
            conn, "default", {"alert_webhook_url": "", "alert_webhook_secret": ""}
        )
    code = cli_main(["--db", str(db), "alerts", "--site-id", "default"])
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["sites"][0]["site_id"] == "default"
    assert out["sites"][0]["evaluation"]["enabled"] is True
    conn = connect(db, read_only=True)
    try:
        states = {
            row[0]: row[1]
            for row in conn.execute(
                "SELECT rule_id, state FROM alert_states WHERE site_id = 'default'"
            ).fetchall()
        }
    finally:
        conn.close()
    assert states.get("error_rate") == "new"
