"""TEMPORARY CI debug probe: why does no JS-driven behavior work in CI browsers?

Deleted after triage. Prints console messages, failed requests,
key JS globals, storage state and a manual login fetch result.
"""

import socket
import threading
import time
import urllib.request
import warnings
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture
def probe_base(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SESSION_SECRET", "synthetic-test-session-secret")
    monkeypatch.setenv("HMAC_KEY", "synthetic-test-hmac-key")
    import uvicorn

    from app.auth.passwords import hash_password
    from app.auth.tokens import create_admin_user
    from app.db.database import writer_transaction
    from app.db.migrations_runner import migrate
    from app.main import create_app

    db = tmp_path / "probe.sqlite3"
    migrate(db)
    with writer_transaction(db) as conn:
        create_admin_user(conn, username="admin", password_hash=hash_password("s3cret-pw"))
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


def test_debug_probe(page, probe_base):
    console = []
    failed = []
    responses = []
    page.on("console", lambda msg: console.append(f"{msg.type}: {msg.text}"))
    page.on("pageerror", lambda exc: console.append(f"pageerror: {exc}"))
    page.on("requestfailed", lambda req: failed.append(f"{req.url} :: {req.failure}"))
    page.on(
        "response",
        lambda resp: responses.append(
            f"{resp.status} {resp.headers.get('content-type', '?')} {resp.url}"
        )
        if "/static/" in resp.url or "favicon" in resp.url
        else None,
    )
    page.add_init_script("window.localStorage.setItem('logcarve-theme', 'dark')")
    page.goto(f"{probe_base}/login")
    for line in console:
        warnings.warn(f"E2E-CONSOLE: {line}")
    for line in failed:
        warnings.warn(f"E2E-FAILEDREQ: {line}")
    for line in responses:
        warnings.warn(f"E2E-STATICRESP: {line}")
    warnings.warn(
        "E2E-THEME: " + str(page.locator("html").get_attribute("data-theme"))
    )
    warnings.warn(
        "E2E-CSRF-GLOBAL: "
        + str(page.evaluate("() => typeof window.LogcarveCSRF"))
    )
    warnings.warn(
        "E2E-STORAGE: "
        + str(page.evaluate("() => window.localStorage.getItem('logcarve-theme')"))
    )
    warnings.warn("E2E-HTMX: " + str(page.evaluate("() => typeof window.htmx")))
    result = page.evaluate(
        """async () => {
            const r = await fetch('/api/v1/admin/login', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({username: 'admin', password: 's3cret-pw'}),
            });
            const body = await r.json().catch(() => ({}));
            return {status: r.status, hasToken: !!body.csrf_token};
        }"""
    )
    warnings.warn(f"E2E-MANUALFETCH: {result}")
    assert not console and not failed, "temporary probe dump (deleted after triage)"
