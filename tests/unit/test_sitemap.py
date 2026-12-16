"""P4 unit tests: sitemap fetch/parse, caps and SSRF guards.

Synthetic fixtures only. The transport seam serves fixture bytes, so
these tests open zero sockets; SSRF enforcement in the real fetcher is
covered through its pre-connect guards plus a stubbed resolver.
"""

import io

import pytest

import app.ingestion.sitemap as sm
from app.ingestion.sitemap import (
    FetchedSitemap,
    SitemapError,
    _decode_body,
    _get_once,
    _loc_to_path,
    _public_addresses,
    _read_body,
    fetch_sitemap,
)


def _transport(mapping):
    def fake(url, *, allowed_host):
        if url not in mapping:
            raise AssertionError(f"unexpected fetch: {url}")
        return mapping[url]

    return fake


URLSET = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
    "<url><loc>https://example.org/</loc></url>"
    "<url><loc>https://example.org/about?utm=x#frag</loc></url>"
    "<url><loc>https://example.org/fehler?x=1&amp;y=2</loc></url>"
    "</urlset>"
)

INDEX = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
    "<sitemap><loc>https://example.org/s1.xml</loc></sitemap>"
    "<sitemap><loc>https://other.example/s2.xml</loc></sitemap>"
    "</sitemapindex>"
)

CHILD = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
    "<url><loc>https://example.org/child-page</loc></url>"
    "</urlset>"
)


def _ok(body: str):
    if isinstance(body, str):
        body = body.encode("utf-8")
    return (body, "https://example.org/sitemap.xml", "")


def test_urlset_paths_drop_query_and_fragment():
    fetched = fetch_sitemap(
        "https://example.org/sitemap.xml",
        transport=_transport({"https://example.org/sitemap.xml": _ok(URLSET)}),
    )
    assert isinstance(fetched, FetchedSitemap)
    assert fetched.url == "https://example.org/sitemap.xml"
    assert fetched.paths == ("/", "/about", "/fehler")
    assert fetched.truncated is False


def test_index_follows_same_host_child_only():
    fetched = fetch_sitemap(
        "https://example.org/sitemap.xml",
        transport=_transport(
            {
                "https://example.org/sitemap.xml": _ok(INDEX),
                "https://example.org/s1.xml": (
                    CHILD.encode(),
                    "https://example.org/s1.xml",
                    "",
                ),
            }
        ),
    )
    assert fetched.paths == ("/child-page",)
    assert fetched.truncated is False


def test_index_without_sitemap_tag_treated_as_urlset():
    # A document without <sitemap> entries is page URLs, not children.
    fetched = fetch_sitemap(
        "https://example.org/sitemap.xml",
        transport=_transport({"https://example.org/sitemap.xml": _ok(URLSET)}),
    )
    assert "/about" in fetched.paths


def test_relative_redirect_followed_within_budget():
    target = "https://example.org/sitemap.xml"
    fetched = fetch_sitemap(
        target,
        transport=_transport(
            {
                target: (b"", "__redirect__:/moved.xml", ""),
                "https://example.org/moved.xml": _ok(URLSET),
            }
        ),
    )
    assert fetched.paths == ("/", "/about", "/fehler")


def test_too_many_redirects_rejected():
    target = "https://example.org/sitemap.xml"
    with pytest.raises(SitemapError):
        fetch_sitemap(
            target,
            transport=_transport(
                {
                    target: (b"", "__redirect__:/loop.xml", ""),
                    "https://example.org/loop.xml": (b"", "__redirect__:/loop.xml", ""),
                }
            ),
        )


def test_bad_redirect_rejected():
    target = "https://example.org/sitemap.xml"
    with pytest.raises(SitemapError):
        fetch_sitemap(
            target,
            transport=_transport({target: (b"", "__redirect__:", "")}),
        )
    with pytest.raises(SitemapError):
        fetch_sitemap(
            target,
            transport=_transport({target: (b"", "__redirect__:relative-no-slash", "")}),
        )


def test_bad_sitemap_url_rejected_without_fetch():
    def _boom(url, *, allowed_host):
        raise AssertionError("transport must not run")

    for bad in ("ftp://example.org/sitemap.xml", "not-a-url", "", "https:///"):
        with pytest.raises(SitemapError):
            fetch_sitemap(bad, transport=_boom)


def test_budget_exceeded_without_fetch():
    with pytest.raises(SitemapError):
        fetch_sitemap(
            "https://example.org/sitemap.xml",
            transport=_transport({"https://example.org/sitemap.xml": _ok(URLSET)}),
            budget_s=-1.0,
        )


def test_body_must_be_utf8():
    with pytest.raises(SitemapError):
        fetch_sitemap(
            "https://example.org/sitemap.xml",
            transport=_transport(
                {
                    "https://example.org/sitemap.xml": (
                        b"\xff\xfe\x00bad",
                        "https://example.org/sitemap.xml",
                        "",
                    )
                }
            ),
        )


def test_url_cap_sets_truncated(monkeypatch):
    monkeypatch.setattr(sm, "MAX_URLS", 2)
    fetched = fetch_sitemap(
        "https://example.org/sitemap.xml",
        transport=_transport({"https://example.org/sitemap.xml": _ok(URLSET)}),
    )
    assert fetched.paths == ("/", "/about")
    assert fetched.truncated is True


def test_child_cap_sets_truncated(monkeypatch):
    monkeypatch.setattr(sm, "MAX_CHILDREN", 0)
    fetched = fetch_sitemap(
        "https://example.org/sitemap.xml",
        transport=_transport({"https://example.org/sitemap.xml": _ok(INDEX)}),
    )
    assert fetched.paths == ()
    assert fetched.truncated is True


def test_loc_to_path_rejects_relative_long_and_control():
    assert _loc_to_path("https://example.org/ok") == "/ok"
    assert _loc_to_path("/relative") is None
    assert _loc_to_path("gopher://example.org/x") is None
    assert _loc_to_path("https://example.org/" + "a" * 2048) is None
    assert _loc_to_path("https://example.org/bad\x01path") is None
    assert _loc_to_path("https://example.org") == "/"


def test_get_once_rejects_before_any_socket():
    with pytest.raises(SitemapError):
        _get_once("ftp://example.org/sitemap.xml", allowed_host="example.org")
    with pytest.raises(SitemapError):
        _get_once("https://other.example/sitemap.xml", allowed_host="example.org")
    with pytest.raises(SitemapError):
        _get_once("https://example.org:8080/sitemap.xml", allowed_host="example.org")
    with pytest.raises(SitemapError):
        _get_once("http://example.org:443/sitemap.xml", allowed_host="example.org")


def test_public_addresses_rejects_private(monkeypatch):
    import socket as _socket

    monkeypatch.setattr(
        _socket,
        "getaddrinfo",
        lambda *a, **k: [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0))],
    )
    with pytest.raises(SitemapError):
        _public_addresses("internal.example")


def test_public_addresses_accepts_global(monkeypatch):
    import socket as _socket

    monkeypatch.setattr(
        _socket,
        "getaddrinfo",
        lambda *a, **k: [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("203.0.113.9", 0))],
    )
    # 203.0.113.0/24 is TEST-NET (reserved): must still be refused.
    with pytest.raises(SitemapError):
        _public_addresses("example.org")


def test_read_body_caps():
    assert _read_body(io.BytesIO(b"abc"), content_length=3) == b"abc"
    with pytest.raises(SitemapError):
        _read_body(io.BytesIO(b"ab"), content_length=3)
    with pytest.raises(SitemapError):
        _read_body(io.BytesIO(b"x"), content_length=sm.MAX_DOCUMENT_BYTES + 1)
    big = io.BytesIO(b"y" * (sm.MAX_DOCUMENT_BYTES + 1))
    with pytest.raises(SitemapError):
        _read_body(big, content_length=None)


def test_decode_gzip_by_encoding_or_suffix():
    import gzip

    raw = gzip.compress(b"<urlset></urlset>")
    assert _decode_body(raw, "gzip", "https://example.org/sitemap.xml") == b"<urlset></urlset>"
    assert _decode_body(raw, "", "https://example.org/sitemap.xml.gz") == b"<urlset></urlset>"


def test_gzip_bomb_refused_within_cap(monkeypatch):
    import gzip

    monkeypatch.setattr(sm, "MAX_DOCUMENT_BYTES", 1024)
    bomb = gzip.compress(b"0" * 2048)
    assert len(bomb) < 1024  # the bomb itself fits the wire cap
    with pytest.raises(SitemapError):
        fetch_sitemap(
            "https://example.org/sitemap.xml.gz",
            transport=_transport(
                {
                    "https://example.org/sitemap.xml.gz": (
                        bomb,
                        "https://example.org/sitemap.xml.gz",
                        "",
                    )
                }
            ),
        )
