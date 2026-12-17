"""Server-side read-only model listing for Assistant settings.

ADR 0004 update 2026-12-17: after a provider key is entered, the
operator may fetch that provider's model list through the product
server and pick from it. Only the exact ``host + list_path``
endpoints vetted in :mod:`app.ai.catalog` are ever contacted; the
caller intersects the result with the allowlisted catalog, so only
verified-pricing models are ever offered or saved. Listing spends no
budget and creates no allowance; any transport or parse failure
raises :class:`ProviderError` and the caller keeps the static catalog
with an honest note. Keys never enter logs, exceptions or usage
records.
"""

from collections.abc import Callable

from app.ai import catalog as ai_catalog
from app.ai.providers import _http
from app.ai.providers.anthropic_messages import ANTHROPIC_VERSION
from app.ai.providers.base import ProviderError
from app.ai.settings_store import KEY_MAX_CHARS, WORKSPACE_MAX_CHARS

#: Socket bound for one listing call; the settings page awaits it
#: directly, so it stays well below inference timeouts.
LIST_TIMEOUT_S = 20.0

#: Listing payloads are small metadata; hundreds of entries still fit.
LIST_MAX_RESPONSE_BYTES = 65536

#: Hard cap on parsed candidate IDs; pagination beyond it is ignored.
LIST_MAX_MODELS = 200


def list_url(provider: str) -> str:
    """Exact allowlisted HTTPS list URL for one provider.

    Built only from catalog host/port/path (explicit ``:443`` like the
    inference transports); unknown providers fail closed.
    """
    entry = ai_catalog.CATALOG.get(provider)
    if entry is None or not entry.list_path:
        raise ProviderError(f"unknown provider: {provider!r}")
    return f"https://{entry.endpoint_host}:{entry.endpoint_port}{entry.list_path}"


def list_headers(provider: str, key: str, workspace_id: str | None = None) -> dict[str, str]:
    """Auth headers for one provider's list call.

    Mirrors the verified inference transports: Bearer for Meta/OpenAI
    and Anthropic (plus ``anthropic-version`` and the optional
    workspace binding), ``x-goog-api-key`` header for Gemini. The key
    travels in the header only, never in the URL.
    """
    if not isinstance(key, str) or not 1 <= len(key) <= KEY_MAX_CHARS:
        raise ProviderError("The provider key is missing.")
    if provider == "gemini":
        return {"x-goog-api-key": key, "Accept": "application/json"}
    if provider == "anthropic":
        headers = {
            "Authorization": f"Bearer {key}",
            "anthropic-version": ANTHROPIC_VERSION,
            "Accept": "application/json",
        }
        if workspace_id:
            if not isinstance(workspace_id, str) or len(workspace_id) > WORKSPACE_MAX_CHARS:
                raise ProviderError("The workspace ID is invalid.")
            headers["anthropic-workspace-id"] = workspace_id
        return headers
    if provider in ("meta", "openai"):
        return {"Authorization": f"Bearer {key}", "Accept": "application/json"}
    raise ProviderError(f"unknown provider: {provider!r}")


def _clean_id(candidate: object) -> str | None:
    """One plausible model ID, or ``None`` for anything malformed."""
    if not isinstance(candidate, str):
        return None
    if not 1 <= len(candidate) <= 128:
        return None
    if not candidate.isascii() or any(ord(char) < 33 or char.isspace() for char in candidate):
        return None
    return candidate


def extract_model_ids(provider: str, payload: dict) -> list[str]:
    """Candidate model IDs from one provider's list payload.

    Strict about container shape (a wrong envelope is a malformed
    answer), lenient about single entries (malformed entries are
    skipped). Gemini's native shape carries ``models/{id}`` resource
    names, preferring ``baseModelId`` when present. Duplicates collapse;
    the result is capped at :data:`LIST_MAX_MODELS`.
    """
    if not isinstance(payload, dict):
        raise ProviderError("The provider answer is malformed.")
    if provider == "gemini":
        entries = payload.get("models")
        if not isinstance(entries, list):
            raise ProviderError("The provider answer is malformed.")
        found: list[str] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            raw = entry.get("baseModelId") or entry.get("name")
            if not isinstance(raw, str):
                continue
            if "/" in raw:
                raw = raw.rsplit("/", 1)[-1]
            cleaned = _clean_id(raw)
            if cleaned is not None and cleaned not in found:
                found.append(cleaned)
            if len(found) >= LIST_MAX_MODELS:
                break
        return found
    if provider in ("meta", "openai", "anthropic"):
        entries = payload.get("data")
        if not isinstance(entries, list):
            raise ProviderError("The provider answer is malformed.")
        found = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            cleaned = _clean_id(entry.get("id"))
            if cleaned is not None and cleaned not in found:
                found.append(cleaned)
            if len(found) >= LIST_MAX_MODELS:
                break
        return found
    raise ProviderError(f"unknown provider: {provider!r}")


def fetch_models(
    provider: str,
    key: str,
    *,
    workspace_id: str | None = None,
    transport: Callable[..., dict] | None = None,
) -> list[str]:
    """Candidate model IDs from the provider's native list endpoint.

    Exactly one allowlisted HTTPS GET with redirect refusal, bounded
    bytes and no retries; inference never runs here. Raises
    :class:`ProviderError` (or its :class:`ProviderTimeout` subclass)
    with key-free messages on any failure.
    """
    url = list_url(provider)
    headers = list_headers(provider, key, workspace_id)
    call = transport or _http.get_json
    payload = call(
        url=url,
        headers=headers,
        timeout_s=LIST_TIMEOUT_S,
        max_response_bytes=LIST_MAX_RESPONSE_BYTES,
    )
    return extract_model_ids(provider, payload)


def approved_models(provider: str, candidates: list[str]) -> list[str]:
    """Catalog-allowlisted models confirmed by the provider, in order.

    The intersection guarantees only verified-pricing models are ever
    offered or saved, whatever the provider lists.
    """
    try:
        ordered = ai_catalog.models_for(provider)
    except KeyError as exc:
        raise ProviderError(f"unknown provider: {provider!r}") from exc
    wanted = set(candidates)
    return [model for model in ordered if model in wanted]
