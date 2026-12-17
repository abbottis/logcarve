"""Language choice persistence in a real browser (A2).

Select German in the header, then prove the choice survives a side-nav
click and a full reload even when the cookie is ineffective (the URLs
themselves carry ``lang``). Also guards the header dropdown against
shrinking back to the tiny variant. Repeatable against a loopback
server with synthetic fixtures; coordinator executes:
  uv run --locked pytest tests/e2e/test_language_persistence.py -q
"""

import socket
import threading
import time
import urllib.request
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "combined" / "nginx_combined.txt"
STATE = (
    "site=default&range=custom&from=2026-10-27T00:00:00%2B00:00"
    "&to=2026-10-28T00:00:00%2B00:00&tz=Europe%2FBerlin&source=example-combined"
)


def _free_port() -> int:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]
    except PermissionError:
        pytest.skip("loopback sockets are unavailable in this sandbox")


@pytest.fixture
def lang_base(tmp_path, monkeypatch):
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
    (root / "access.log").write_bytes(FIXTURE.read_bytes())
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


def test_language_choice_survives_nav_and_reload(page, lang_base):
    page.goto(f"{lang_base}/login")
    page.fill("#username", "admin")
    page.fill("#password", "s3cret-pw")
    page.click("button[type=submit]")
    page.wait_for_url(f"{lang_base}/", timeout=10000)

    page.goto(f"{lang_base}/?{STATE}")
    select = page.locator("#lang-select")
    assert select.count() == 1
    # Comfortable control, not the tiny variant (select-sm is 32px tall).
    box = select.bounding_box()
    assert box is not None and box["height"] >= 36, box
    select.select_option("de")
    with page.expect_navigation():
        page.locator('form[data-lang-form] button[type="submit"]').click()
    assert page.evaluate("document.documentElement.lang") == "de"

    # Side-nav click keeps the choice through the URL, not just cookies.
    with page.expect_navigation():
        page.locator('#side-nav a[href^="/security"]').click()
    assert parse_qs(urlsplit(page.url).query).get("lang") == ["de"], page.url
    assert page.evaluate("document.documentElement.lang") == "de"

    # Full reload without relying on the cookie jar.
    context = page.context
    context.clear_cookies()
    page.reload()
    assert page.evaluate("document.documentElement.lang") == "de", page.url
