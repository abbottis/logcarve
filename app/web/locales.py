"""Central locale catalog access for web templates.

Keys live in ``config/locales/<locale>.json``; English (``en``) is the
fallback catalog. The active request locale travels in a
``ContextVar`` set by the locale middleware (``?lang=`` wins over the
``lc_lang`` cookie, anything else falls back to ``en``), so every
``t()`` call in routes, label helpers and templates renders in the
selected language without threading a translator through signatures.
API contracts, model prompts and stored values stay English-only.
"""

import json
from contextvars import ContextVar, Token
from pathlib import Path

LOCALES_DIR = Path(__file__).resolve().parent.parent.parent / "config" / "locales"

#: Shipped UI locales in selector order. Identifiers are allowlisted:
#: anything else resolves to ``en`` and never touches the filesystem.
SUPPORTED_LOCALES = ("en", "de", "fr", "es", "zh-Hans")

#: Display names for the language selector (endonyms, never translated keys).
LOCALE_NAMES = {
    "en": "English",
    "de": "Deutsch",
    "fr": "Français",
    "es": "Español",
    "zh-Hans": "简体中文",
}

#: Cookie carrying the persisted UI language choice.
LOCALE_COOKIE = "lc_lang"


def load_catalog(locale: str = "en") -> dict[str, str]:
    path = LOCALES_DIR / f"{locale}.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {str(k): str(v) for k, v in data.items() if isinstance(k, str)}


_CATALOGS = {locale: load_catalog(locale) for locale in SUPPORTED_LOCALES}
_CATALOG = _CATALOGS["en"]

_current_locale: ContextVar[str] = ContextVar("logcarve_locale", default="en")


def resolve_locale(value: object) -> str:
    """Allowlisted locale code, or ``en`` for anything else."""
    if isinstance(value, str) and value.strip() in SUPPORTED_LOCALES:
        return value.strip()
    return "en"


def request_locale(query_lang: object, cookie_lang: object) -> str:
    """Request locale: explicit ``?lang=`` wins over the cookie, else ``en``."""
    query = resolve_locale(query_lang)
    if isinstance(query_lang, str) and query_lang.strip() in SUPPORTED_LOCALES:
        return query
    cookie = resolve_locale(cookie_lang)
    if isinstance(cookie_lang, str) and cookie_lang.strip() in SUPPORTED_LOCALES:
        return cookie
    return "en"


def current_locale() -> str:
    """Active request locale (``en`` outside a localized request)."""
    return _current_locale.get()


def locale_options() -> list[dict[str, str]]:
    """Selector entries in order: allowlisted codes with display names."""
    return [{"code": code, "label": LOCALE_NAMES[code]} for code in SUPPORTED_LOCALES]


def set_request_locale(locale: str) -> Token[str]:
    """Pin the request locale; the caller must reset with the token."""
    return _current_locale.set(resolve_locale(locale))


def reset_request_locale(token: Token[str]) -> None:
    """Release a pinned request locale."""
    _current_locale.reset(token)


def get_translator(locale: str | None = None):
    """Translator bound to ``locale`` (default: active request locale)."""
    catalog = _CATALOGS.get(locale or current_locale(), _CATALOG)

    def translate(key: str, **values: object) -> str:
        template = catalog.get(key, _CATALOG.get(key, key))
        if not values:
            return template
        try:
            return template.format(**values)
        except (KeyError, ValueError):
            return template

    return translate


def t(key: str, **values: object) -> str:
    """Look up ``key`` in the active request catalog; English fallback."""
    return get_translator()(key, **values)
