"""P5 e2e: alerts page, threshold form and evaluate action in a browser.

Repeatable against a loopback server with synthetic fixtures. Skips
cleanly when loopback sockets are unavailable. Covers the real
user-visible slice: empty states, per-site alert config on the Data
Sources page (CSRF form), the explicit evaluate action, and the open
state it records — with no external requests or console errors.
"""

import socket
import threading
import time
import urllib.request
from pathlib import Path

import pytest
from playwright.sync_api import expect

ROOT = Path(__file__).resolve().parent.parent.parent
STATE = "site=default"

OLD_LINES = (
    '198.51.100.21 - - [27/Oct/2026:10:00:00 +0000] "GET /old-boom HTTP/1.1" 500 128 '
    '"-" "Browser/1.0" example.org - - - - "-"\n'
)


def _free_port() -> int:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]
    except PermissionError:
        pytest.skip("loopback sockets are unavailable in this sandbox")


@pytest.fixture
def alerts_base(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SESSION_SECRET", "synthetic-test-session-secret")
    monkeypatch.setenv("HMAC_KEY", "synthetic-test-hmac-key")
    monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(ROOT / "artifacts" / "playwright-browsers"))
    import uvicorn

    from app.auth.passwords import hash_password
    from app.auth.tokens import create_admin_user
    from app.db.database import writer_transaction
    from app.db.importer import run_import
    from app.db.migrations_runner import migrate
    from app.ingestion.sources import SourceConfig
    from app.main import create_app

    root = tmp_path / "logs"
    root.mkdir()
    (root / "old.log").write_bytes(OLD_LINES.encode())
    db = tmp_path / "alerts_e2e.sqlite3"
    migrate(db)
    with writer_transaction(db) as conn:
        create_admin_user(conn, username="admin", password_hash=hash_password("s3cret-pw"))
    report = run_import(
        db,
        source=SourceConfig(
            source_id="alerts-e2e",
            format_id="nginx_combined",
            allowed_root=root,
            relative_path="old.log",
        ),
        site_id="default",
        site_name="E2E",
        site_hostname="example.org",
        server_type="nginx",
        path_alias="old.log",
        hmac_key=b"synthetic-test-hmac-key",
    )
    assert report.lines_accepted == 1, report
    port = _free_port()
    server = uvicorn.Server(
        uvicorn.Config(
            create_app(db_path=db, secure_cookies=False),
            host="127.0.0.1",
            port=port,
            log_level="error",
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 20
    while True:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=2):
                break
        except OSError:
            pass
        assert time.monotonic() < deadline, "test server did not start"
        time.sleep(0.1)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=10)


def _login(page, base):
    page.goto(f"{base}/login")
    page.fill("#username", "admin")
    page.fill("#password", "s3cret-pw")
    page.click("button[type=submit]")
    page.wait_for_url(f"{base}/", timeout=10000)


def _watch(page):
    errors: list[str] = []
    failed: list[str] = []
    outside: list[str] = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
    page.on("requestfailed", lambda req: failed.append(f"{req.url} {req.failure}"))
    page.on(
        "request",
        lambda req: (
            outside.append(req.url)
            if not (req.url.startswith("http://127.0.0.1") or req.url.startswith("data:"))
            else None
        ),
    )
    return errors, failed, outside


def test_alerts_empty_config_evaluate_and_state(page, alerts_base):
    errors, failed, outside = _watch(page)
    base = alerts_base
    _login(page, base)

    # Empty states before opt-in, with the honest disabled note.
    page.goto(f"{base}/alerts?{STATE}")
    expect(page.locator("h1")).to_contain_text("Alerts")
    expect(page.locator("body")).to_contain_text("No open alerts.")
    expect(page.locator("body")).to_contain_text("disabled")

    # Opt in on the Data Sources page: the real CSRF threshold form
    # of the default site (the create form stays untouched).
    page.goto(f"{base}/data-sources")
    editor = page.locator("details", has_text="default")
    editor.locator("summary").click()
    editor.locator("input[name=alerts_enabled]").check()
    editor.locator("input[name=alert_webhook_url]").fill("https://hooks.example.test/logcarve")
    editor.locator("input[name=alert_webhook_secret]").fill("e2e-webhook-secret-16")
    editor.locator("input[name=alert_error_rate_pct]").fill("5")
    editor.locator("input[name=alert_404_count]").fill("50")
    editor.locator("input[name=alert_stale_hours]").fill("24")
    editor.locator("button[type=submit]").click()
    expect(page.locator("body")).not_to_contain_text("invalid")

    # Explicit evaluate: the stale fixture row fires the first-class
    # stale-data alert; delivery to the fake hook fails closed without
    # breaking the re-rendered page.
    page.goto(f"{base}/alerts?{STATE}")
    page.click("form[action*='/alerts/evaluate'] button[type=submit]")
    expect(page.locator("h1")).to_contain_text("Alerts")
    expect(page.locator("body")).to_contain_text("Stale log data")
    expect(page.locator("body")).not_to_contain_text("No open alerts.")

    assert failed == [], failed
    assert outside == [], outside
    assert errors == [], errors
