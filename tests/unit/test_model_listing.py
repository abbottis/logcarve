"""Unit checks for server-side model listing (ADR 0004 update 2026-12-17).

Pure parse/URL/header logic with injected transports only; no network,
no keys, no provider access. Synthetic payloads throughout.
"""

import pytest

from app.ai import model_listing
from app.ai.providers.base import ProviderError


def test_list_urls_are_exact_allowlisted_endpoints():
    assert model_listing.list_url("meta") == "https://api.meta.ai:443/v1/models"
    assert model_listing.list_url("openai") == "https://api.openai.com:443/v1/models"
    assert (
        model_listing.list_url("gemini")
        == "https://generativelanguage.googleapis.com:443/v1beta/models"
    )
    assert model_listing.list_url("anthropic") == "https://api.anthropic.com:443/v1/models"


def test_list_url_rejects_unknown_provider():
    with pytest.raises(ProviderError):
        model_listing.list_url("acme")


def test_list_headers_mirror_verified_transports():
    assert model_listing.list_headers("meta", "k")["Authorization"] == "Bearer k"
    assert model_listing.list_headers("openai", "k")["Authorization"] == "Bearer k"
    gemini = model_listing.list_headers("gemini", "k")
    assert gemini["x-goog-api-key"] == "k"
    assert "Authorization" not in gemini
    claude = model_listing.list_headers("anthropic", "k")
    assert claude["Authorization"] == "Bearer k"
    assert "anthropic-version" in claude
    assert "anthropic-workspace-id" not in claude
    scoped = model_listing.list_headers("anthropic", "k", "ws_1")
    assert scoped["anthropic-workspace-id"] == "ws_1"


def test_list_headers_reject_missing_key_and_unknown_provider():
    with pytest.raises(ProviderError):
        model_listing.list_headers("meta", "")
    with pytest.raises(ProviderError):
        model_listing.list_headers("acme", "k")


def test_extract_openai_style_payload():
    payload = {"object": "list", "data": [{"id": "a"}, {"id": "b"}, {"id": 7}, {"x": 1}]}
    assert model_listing.extract_model_ids("openai", payload) == ["a", "b"]
    assert model_listing.extract_model_ids("meta", payload) == ["a", "b"]
    assert model_listing.extract_model_ids("anthropic", payload) == ["a", "b"]


def test_extract_rejects_wrong_envelope():
    with pytest.raises(ProviderError):
        model_listing.extract_model_ids("openai", {"data": {"id": "a"}})
    with pytest.raises(ProviderError):
        model_listing.extract_model_ids("openai", {"other": []})
    with pytest.raises(ProviderError):
        model_listing.extract_model_ids("gemini", {"models": "nope"})
    with pytest.raises(ProviderError):
        model_listing.extract_model_ids("acme", {"data": []})


def test_extract_gemini_native_shape_prefers_base_id():
    payload = {
        "models": [
            {"name": "models/gemini-3.8-flash", "baseModelId": "gemini-3.8-flash"},
            {"name": "models/other-1"},
            {"name": "models/bad id"},
            {"name": 5},
            "junk",
        ]
    }
    assert model_listing.extract_model_ids("gemini", payload) == [
        "gemini-3.8-flash",
        "other-1",
    ]


def test_fetch_models_uses_one_allowlisted_get():
    seen = {}

    def fake_transport(*, url, headers, timeout_s, max_response_bytes):
        seen.update(url=url, headers=dict(headers))
        assert timeout_s == model_listing.LIST_TIMEOUT_S
        assert max_response_bytes == model_listing.LIST_MAX_RESPONSE_BYTES
        return {"object": "list", "data": [{"id": "gpt-6.1-terra"}]}

    assert model_listing.fetch_models("openai", "typed-key", transport=fake_transport) == [
        "gpt-6.1-terra"
    ]
    assert seen["url"] == "https://api.openai.com:443/v1/models"
    assert seen["headers"]["Authorization"] == "Bearer typed-key"


def test_fetch_models_propagates_provider_failure_key_free():
    def failing_transport(**kwargs):
        raise ProviderError("The provider refused the request (401).")

    with pytest.raises(ProviderError, match="refused"):
        model_listing.fetch_models("meta", "bad-key", transport=failing_transport)


def test_approved_models_intersects_in_catalog_order():
    assert model_listing.approved_models("openai", ["zzz", "gpt-6.1-terra"]) == ["gpt-6.1-terra"]
    assert model_listing.approved_models("meta", ["zzz"]) == []
    with pytest.raises(ProviderError):
        model_listing.approved_models("acme", ["x"])
