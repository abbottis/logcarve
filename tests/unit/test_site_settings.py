"""P1 unit tests: per-site settings validation and defaults.

Pure sqlite (in-memory) with minimal DDL mirroring migrations
0001 (sites) and 0010 (site_settings). Synthetic only.
"""

import sqlite3

import pytest

from app.db import site_settings as store


@pytest.fixture
def conn():
    db = sqlite3.connect(":memory:")
    db.execute(
        "CREATE TABLE sites (id TEXT PRIMARY KEY, name TEXT NOT NULL,"
        " hostname TEXT NOT NULL, timezone TEXT NOT NULL,"
        " created_at TEXT NOT NULL)"
    )
    db.execute(
        "CREATE TABLE site_settings (site_id TEXT NOT NULL"
        " REFERENCES sites (id) ON DELETE CASCADE,"
        " key TEXT NOT NULL, value TEXT NOT NULL DEFAULT '',"
        " updated_at TEXT NOT NULL, PRIMARY KEY (site_id, key))"
    )
    db.execute(
        "INSERT INTO sites (id, name, hostname, timezone, created_at)"
        " VALUES ('default', 'Default', 'example.org', 'UTC', '2026-01-01T00:00:00+00:00')"
    )
    return db


def test_unknown_key_rejected(conn):
    with pytest.raises(ValueError):
        store.set_many(conn, "default", {"nope": "1"})


def test_bad_values_rejected_before_any_write(conn):
    with pytest.raises(ValueError):
        store.set_many(conn, "default", {"retention_days": "0"})
    with pytest.raises(ValueError):
        store.set_many(conn, "default", {"retention_days": "3651"})
    with pytest.raises(ValueError):
        store.set_many(conn, "default", {"retention_days": "abc"})
    with pytest.raises(ValueError):
        store.set_many(conn, "default", {"bot_verify_enabled": "2"})
    with pytest.raises(ValueError):
        store.set_many(conn, "default", {"sitemap_url": "ftp://x/y"})
    with pytest.raises(ValueError):
        store.set_many(conn, "default", {"alert_webhook_url": "http://plain/x"})
    with pytest.raises(ValueError):
        store.set_many(conn, "ghost", {"retention_days": "30"})
    assert store.get_all(conn, "default")["retention_days"] == ""


def test_roundtrip_and_defaults(conn):
    defaults = store.get_all(conn, "default")
    assert defaults["retention_days"] == ""
    assert defaults["bot_verify_enabled"] == "0"
    assert defaults["alerts_enabled"] == "0"
    store.set_many(conn, "default", {"retention_days": "30", "sitemap_enabled": "1"})
    assert store.get_all(conn, "default")["retention_days"] == "30"
    store.set_many(conn, "default", {"retention_days": ""})
    assert store.get_all(conn, "default")["retention_days"] == ""


def test_effective_retention_falls_back_to_global(conn):
    assert store.effective_retention_days(conn, "default", global_days=30) == 30
    store.set_many(conn, "default", {"retention_days": "7"})
    assert store.effective_retention_days(conn, "default", global_days=30) == 7


def test_egress_flags_default_off(conn):
    assert store.egress_enabled(conn, "default", "bot_verify_enabled") is False
    assert store.egress_enabled(conn, "default", "sitemap_enabled") is False
    assert store.egress_enabled(conn, "default", "alerts_enabled") is False
    store.set_many(conn, "default", {"bot_verify_enabled": "1"})
    assert store.egress_enabled(conn, "default", "bot_verify_enabled") is True


def test_site_id_validation():
    assert store.validate_site_id("default") is None
    assert store.validate_site_id("shop-2_eu.example") is None
    assert store.validate_site_id("") is not None
    assert store.validate_site_id("../evil") is not None
    assert store.validate_site_id("has space") is not None
    assert store.validate_site_id("x" * 129) is not None
    assert store.validate_site_id(None) is not None


def test_hostname_and_name_validation():
    assert store.validate_hostname("example.org") is None
    assert store.validate_hostname("a" * 64 + ".example.org") is None
    assert store.validate_hostname("") is not None
    assert store.validate_hostname("has space.example") is not None
    assert store.validate_hostname("http://x.example/") is not None
    assert store.validate_site_name("Shop EU") is None
    assert store.validate_site_name("") is not None
    assert store.validate_site_name("x" * 129) is not None
    assert store.validate_site_name("bad\x01name") is not None
