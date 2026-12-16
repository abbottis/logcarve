"""P3 unit tests: identity config, matching, verification, batching.

Fake resolvers only — no network. Synthetic data only.
"""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.ingestion import bot_verify as bv

NOW = datetime(2026, 11, 1, tzinfo=UTC)

GOOD_CONFIG = {
    "providers": {
        "google": {
            "match": ["googlebot"],
            "domains": [".googlebot.com"],
            "ranges": ["203.0.113.0/24"],
        },
        "bing": {
            "match": ["bingbot"],
            "domains": [".search.msn.com"],
            "ranges": [],
        },
    }
}


def write_config(tmp_path: Path, obj) -> Path:
    import json

    path = tmp_path / "bot_identity.json"
    path.write_text(json.dumps(obj), encoding="utf-8")
    return path


def load(tmp_path: Path, obj=GOOD_CONFIG) -> bv.IdentityConfig:
    return bv.load_identity_config(write_config(tmp_path, obj))


class FakeResolver:
    """Scripted reverse/forward DNS with call counts; errors on demand."""

    def __init__(self, reverse=None, forward=None, fail=False):
        self.reverse_map = reverse or {}
        self.forward_map = forward or {}
        self.fail = fail
        self.reverse_calls = 0
        self.forward_calls = 0
        self.closed = False

    def reverse(self, ip):
        self.reverse_calls += 1
        if self.fail:
            return None, "timeout"
        return (self.reverse_map.get(ip), None) if ip in self.reverse_map else (None, "nxdomain")

    def forward(self, hostname):
        self.forward_calls += 1
        if self.fail:
            return set(), "timeout"
        return set(self.forward_map.get(hostname, ())), None

    def close(self):
        self.closed = True


def test_config_validation(tmp_path):
    config = load(tmp_path)
    assert {p.key for p in config.providers} == {"google", "bing"}
    assert config.dns_timeout_s == pytest.approx(2.5)
    with pytest.raises(ValueError):
        bv.load_identity_config(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{nope", encoding="utf-8")
    with pytest.raises(ValueError):
        bv.load_identity_config(bad)
    with pytest.raises(ValueError):
        load(tmp_path, {"providers": {}})
    with pytest.raises(ValueError):
        load(tmp_path, {"providers": {"g": {"match": [], "domains": [], "ranges": []}}})
    with pytest.raises(ValueError):
        load(tmp_path, {"providers": {"g": {"match": ["x"], "domains": ["no-dot"], "ranges": []}}})
    with pytest.raises(ValueError):
        load(
            tmp_path,
            {"providers": {"g": {"match": ["x"], "domains": [".ok."], "ranges": ["999.1.1.0/24"]}}},
        )


def test_match_provider(tmp_path):
    config = load(tmp_path)
    assert bv.match_provider("Mozilla/5.0 (compatible; Googlebot/2.1)", config).key == "google"
    assert bv.match_provider("bingbot/2.0", config).key == "bing"
    assert bv.match_provider("curl/8.0", config) is None
    assert bv.match_provider(None, config) is None
    assert bv.match_provider("", config) is None


def test_verify_rdns_confirmed(tmp_path):
    config = load(tmp_path)
    google = next(p for p in config.providers if p.key == "google")
    resolver = FakeResolver(
        reverse={"66.249.66.1": "crawl-66-249-66-1.googlebot.com"},
        forward={"crawl-66-249-66-1.googlebot.com": {"66.249.66.1"}},
    )
    verdict, method, expires = bv.verify_ip("66.249.66.1", google, resolver, now=NOW)
    assert (verdict, method) == (bv.VERIFIED, bv.METHOD_RDNS)
    assert expires == NOW + bv.TTL_VERIFIED


def test_verify_range_hit_without_dns(tmp_path):
    config = load(tmp_path)
    google = next(p for p in config.providers if p.key == "google")
    resolver = FakeResolver(fail=True)
    verdict, method, expires = bv.verify_ip("203.0.113.66", google, resolver, now=NOW)
    assert (verdict, method) == (bv.VERIFIED, bv.METHOD_RANGE)
    assert expires == NOW + bv.TTL_VERIFIED


def test_verify_unverified_cases(tmp_path):
    config = load(tmp_path)
    google = next(p for p in config.providers if p.key == "google")
    # Wrong domain suffix (outside the configured range).
    resolver = FakeResolver(
        reverse={"198.51.100.77": "evil.example.com"},
        forward={"evil.example.com": {"198.51.100.77"}},
    )
    verdict, _method, _exp = bv.verify_ip("198.51.100.77", google, resolver, now=NOW)
    assert verdict == bv.UNVERIFIED
    # Forward confirmation fails (different address).
    resolver = FakeResolver(
        reverse={"198.51.100.9": "crawl-198-51-100-9.googlebot.com"},
        forward={"crawl-198-51-100-9.googlebot.com": {"10.9.9.9"}},
    )
    verdict, _method, _exp = bv.verify_ip("198.51.100.9", google, resolver, now=NOW)
    assert verdict == bv.UNVERIFIED


def test_verify_unavailable_on_resolver_failure(tmp_path):
    config = load(tmp_path)
    google = next(p for p in config.providers if p.key == "google")
    resolver = FakeResolver(fail=True)
    verdict, method, expires = bv.verify_ip("198.51.100.9", google, resolver, now=NOW)
    assert (verdict, method) == (bv.CHECK_UNAVAILABLE, bv.METHOD_NONE)
    assert expires == NOW + bv.TTL_UNAVAILABLE


def test_verify_rejects_invalid_ip(tmp_path):
    config = load(tmp_path)
    google = next(p for p in config.providers if p.key == "google")
    with pytest.raises(ValueError):
        bv.verify_ip("not-an-ip", google, FakeResolver(), now=NOW)


def test_batch_verifier_budget_cache_and_triggers(tmp_path):
    ranged = {
        "providers": {
            "google": {
                "match": ["googlebot"],
                "domains": [".googlebot.com"],
                "ranges": ["203.0.113.0/24"],
            }
        },
        "max_lookups_per_run": 1,
    }
    config = bv.load_identity_config(write_config(tmp_path, ranged))
    resolver = FakeResolver(
        reverse={"66.249.66.1": "crawl-66-249-66-1.googlebot.com"},
        forward={"crawl-66-249-66-1.googlebot.com": {"66.249.66.1"}},
    )
    verifier = bv.BatchVerifier(config, resolver=resolver, now=NOW)
    verifier.consider("Googlebot/2.1", "66.249.66.1", "pseudo-a")
    assert verifier.lookups == 1
    assert verifier.pending[0].verdict == bv.VERIFIED
    # Same pseudonym twice: no second lookup.
    verifier.consider("Googlebot/2.1", "66.249.66.1", "pseudo-a")
    assert verifier.lookups == 1
    # New trigger over budget: skipped silently.
    verifier.consider("Googlebot/2.1", "66.249.66.2", "pseudo-b")
    assert verifier.lookups == 1
    assert len(verifier.pending) == 1
    # Non-trigger UA: ignored without spending budget.
    verifier.consider("curl/8.0", "198.51.100.9", "pseudo-c")
    assert verifier.lookups == 1
    # Pre-seeded cache: hit, no lookup.
    verifier2 = bv.BatchVerifier(
        config,
        resolver=resolver,
        now=NOW,
        cache={"pseudo-d": ("google", "verified", "rdns", "2026-11-01T00:00:00+00:00")},
    )
    verifier2.consider("Googlebot/2.1", "66.249.66.3", "pseudo-d")
    assert verifier2.lookups == 0 and verifier2.cache_hits == 1
    verifier.close()
    verifier2.close()
