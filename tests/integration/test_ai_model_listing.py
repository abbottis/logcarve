"""Model listing endpoint: auth, bounds, key discipline, approved-only.

Covers POST /settings/ai/models (ADR 0004 update 2026-12-17):
local-admin session + CSRF only, bounded JSON, typed > stored >
env key precedence, exactly the approved catalog intersection on
success, fixed safe errors otherwise. Provider calls are faked;
no network, no real keys. Synthetic data only.
"""

import os

import pytest
from starlette.testclient import TestClient

from app.ai import model_listing
from app.ai.providers.base import ProviderError
from app.auth.passwords import hash_password
from app.auth.tokens import create_admin_user, issue_token
from app.db.database import writer_transaction
from app.db.migrations_runner import migrate


@pytest.fixture
def listing_app(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SESSION_SECRET", "synthetic-test-session-secret")
    monkeypatch.setenv("HMAC_KEY", "synthetic-test-hmac-key")
    monkeypatch.delenv("DEFAULT_TIMEZONE", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("AI_SETTINGS_KEY", raising=False)
    db = tmp_path / "listing.sqlite3"
    migrate(db)
    with writer_transaction(db) as conn:
        create_admin_user(conn, username="admin", password_hash=hash_password("s3cret-pw"))
        conn.execute(
            "INSERT INTO sites (id, name, hostname, timezone, created_at) VALUES (?, ?, ?, ?, ?)",
            ("default", "s", "example.org", "UTC", "2026-10-27T00:00:00+00:00"),
        )
        _, token = issue_token(conn, name="listing", site_id="default")
    from app.main import create_app

    app = create_app(db_path=db, secure_cookies=False)
    client = TestClient(app, raise_server_exceptions=False)
    login = client.post("/api/v1/admin/login", json={"username": "admin", "password": "s3cret-pw"})
    assert login.status_code == 200
    return client, login.json()["csrf_token"], db, token


def _post(client, csrf, payload, raw=None):
    headers = {"X-CSRF-Token": csrf}
    if raw is not None:
        headers["Content-Type"] = "application/json"
        return client.post("/settings/ai/models", content=raw, headers=headers)
    return client.post("/settings/ai/models", json=payload, headers=headers)


def test_requires_admin_session(listing_app):
    client, _, _, token = listing_app
    bare = TestClient(client.app, raise_server_exceptions=False)
    response = bare.post(
        "/settings/ai/models",
        json={"provider": "openai", "key": "x"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 401


def test_requires_csrf_header(listing_app):
    client, _, _, _ = listing_app
    response = client.post("/settings/ai/models", json={"provider": "openai", "key": "x"})
    assert response.status_code == 403


def test_rejects_unknown_provider_and_bad_shapes(listing_app):
    client, csrf, _, _ = listing_app
    assert _post(client, csrf, {"provider": "acme", "key": "x"}).status_code == 400
    assert _post(client, csrf, {"provider": "openai", "workspace_id": "w"}).status_code == 400
    assert _post(client, csrf, ["openai"]).status_code == 400
    big = _post(client, csrf, None, raw=b'{"provider": "openai", "key": "' + b"y" * 5000 + b'"}')
    assert big.status_code == 400


def test_no_key_available_is_fixed_error(listing_app):
    client, csrf, _, _ = listing_app
    response = _post(client, csrf, {"provider": "openai", "key": ""})
    assert response.status_code == 400
    assert "Enter a key above" in response.json()["error"]


def test_typed_key_success_returns_only_approved(listing_app, monkeypatch):
    client, csrf, _, _ = listing_app
    seen = {}

    def fake_fetch(provider, key, *, workspace_id=None):
        seen.update(provider=provider, key=key, workspace_id=workspace_id)
        return ["zzz-not-approved", "gpt-6.1-terra"]

    monkeypatch.setattr(model_listing, "fetch_models", fake_fetch)
    response = _post(client, csrf, {"provider": "openai", "key": "typed-secret"})
    assert response.status_code == 200, response.text
    assert response.json() == {"provider": "openai", "models": ["gpt-6.1-terra"]}
    assert seen == {"provider": "openai", "key": "typed-secret", "workspace_id": None}
    assert "typed-secret" not in response.text
    assert "zzz-not-approved" not in response.text


def test_provider_failure_is_fixed_502_without_leak(listing_app, monkeypatch):
    client, csrf, _, _ = listing_app

    def failing_fetch(provider, key, *, workspace_id=None):
        raise ProviderError("The provider refused the request (401).")

    monkeypatch.setattr(model_listing, "fetch_models", failing_fetch)
    response = _post(client, csrf, {"provider": "meta", "key": "typed-secret"})
    assert response.status_code == 502
    assert "approved list below still applies" in response.json()["error"]
    assert "typed-secret" not in response.text
    assert "401" not in response.text


def test_workspace_with_invalid_shape_is_rejected(listing_app):
    client, csrf, _, _ = listing_app
    response = _post(client, csrf, {"provider": "anthropic", "key": "k", "workspace_id": "bad id"})
    assert response.status_code == 400
    assert "invalid" in response.json()["error"].lower()


def test_operator_config_key_used_when_present(listing_app, monkeypatch):
    client, csrf, _, _ = listing_app
    monkeypatch.setenv("openai_api_key", "cfg-key-1")
    seen = {}

    def fake_fetch(provider, key, *, workspace_id=None):
        seen["key"] = key
        return ["gpt-6.1-terra"]

    monkeypatch.setattr(model_listing, "fetch_models", fake_fetch)
    response = _post(client, csrf, {"provider": "openai", "key": ""})
    assert response.status_code == 200, response.text
    assert seen["key"] == "cfg-key-1"


def test_env_fallback_key_used_when_nothing_stored(listing_app, monkeypatch):
    client, csrf, _, _ = listing_app
    monkeypatch.setenv("OPENAI_API_KEY", "env-key-123")
    seen = {}

    def fake_fetch(provider, key, *, workspace_id=None):
        seen["key"] = key
        return ["gpt-6.1-terra"]

    monkeypatch.setattr(model_listing, "fetch_models", fake_fetch)
    response = _post(client, csrf, {"provider": "openai", "key": ""})
    assert response.status_code == 200, response.text
    assert seen["key"] == "env-key-123"


def test_stored_key_wins_over_env_and_tamper_fails_closed(listing_app, monkeypatch):
    from app.ai import settings_store

    client, csrf, db, _ = listing_app
    settings_key = os.urandom(32)
    monkeypatch.setenv("AI_SETTINGS_KEY", settings_key.hex())
    monkeypatch.setenv("OPENAI_API_KEY", "env-key-123")
    with writer_transaction(db) as conn:
        settings_store.set_setting(
            conn,
            settings_store.KEY_SETTING_PREFIX + "openai",
            settings_store.encrypt_provider_key("openai", "stored-secret", key=settings_key),
        )
    seen = {}

    def fake_fetch(provider, key, *, workspace_id=None):
        seen["key"] = key
        return ["gpt-6.1-terra"]

    monkeypatch.setattr(model_listing, "fetch_models", fake_fetch)
    response = _post(client, csrf, {"provider": "openai", "key": ""})
    assert response.status_code == 200, response.text
    assert seen["key"] == "stored-secret"

    with writer_transaction(db) as conn:
        settings_store.set_setting(
            conn, settings_store.KEY_SETTING_PREFIX + "openai", "tampered-blob"
        )
    tampered = _post(client, csrf, {"provider": "openai", "key": ""})
    assert tampered.status_code == 400
    assert "settings key is unavailable" in tampered.json()["error"]
