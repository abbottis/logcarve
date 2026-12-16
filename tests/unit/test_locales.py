"""R1 locale unit checks: resolution, fallback and catalog parity.

Pure catalog logic: no database, no network, synthetic only. Request
wiring (middleware cookie, page rendering) is covered by the web
integration tests; these pin the allowlist contract and prove every
shipped catalog carries exactly the English key set.
"""

from app.web import locales as loc


def test_default_locale_is_english():
    assert loc.current_locale() == "en"
    assert loc.t("overview.title") == "Overview"


def test_resolve_locale_allowlist_only():
    assert loc.resolve_locale("de") == "de"
    assert loc.resolve_locale("zh-Hans") == "zh-Hans"
    assert loc.resolve_locale("xx") == "en"
    assert loc.resolve_locale("") == "en"
    assert loc.resolve_locale(None) == "en"
    assert loc.resolve_locale(" de ") == "de"
    assert loc.resolve_locale("../en") == "en"


def test_request_locale_query_wins_then_cookie_then_english():
    assert loc.request_locale("fr", "de") == "fr"
    assert loc.request_locale("", "es") == "es"
    assert loc.request_locale(None, "zh-Hans") == "zh-Hans"
    assert loc.request_locale("xx", "de") == "de"
    assert loc.request_locale("xx", "yy") == "en"
    assert loc.request_locale(None, None) == "en"


def test_set_and_reset_request_locale():
    token = loc.set_request_locale("de")
    try:
        assert loc.current_locale() == "de"
        assert loc.t("overview.title") == "Übersicht"
    finally:
        loc.reset_request_locale(token)
    assert loc.current_locale() == "en"


def test_translator_falls_back_per_key_then_to_key():
    german = loc.get_translator("de")
    assert german("overview.title") == "Übersicht"
    assert german("paging.showing", start=1, end=5, total=9) == "Zeige 1–5 von 9"
    assert german("no.such.key") == "no.such.key"
    # Missing interpolation values render the raw template, never blank.
    assert loc.get_translator("fr")("compare.events_count") == "{count} événements observés"
    assert loc.get_translator("zh-Hans")("journeys.duration_seconds", count=3) == "3 秒"


def test_every_catalog_matches_the_english_key_set():
    english = loc.load_catalog("en")
    assert len(english) > 300, "coverage anchor: the catalog is not trivially small"
    for locale in loc.SUPPORTED_LOCALES:
        catalog = loc.load_catalog(locale)
        assert set(catalog) == set(english), locale
        assert all(isinstance(value, str) and value for value in catalog.values()), locale


def test_locale_options_cover_supported_locales_in_order():
    options = loc.locale_options()
    assert [entry["code"] for entry in options] == list(loc.SUPPORTED_LOCALES)
    assert options[0] == {"code": "en", "label": "English"}
    assert options[3] == {"code": "es", "label": "Español"}
    assert options[4]["label"] == "简体中文"
