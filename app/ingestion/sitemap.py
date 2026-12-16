"""Sitemap fetching and parsing for reconciliation (P4).

Explicit operator refresh only — never automatic, never a crawler.
The fetcher is a minimal HTTP/1.1 client with hardening that stdlib
helpers do not offer in one place:

- SSRF defense: only the configured sitemap host is ever contacted
  (same-host redirects only, default ports only), every resolved
  address must be globally routable (no private/loopback/link-local/
  multicast/reserved), and DNS is resolved once per fetch.
- No XML parser: ``<loc>`` URLs are extracted with a bounded regex,
  so entity-expansion bombs (billion laughs) cannot trigger.
- Hard caps: 10 MiB per document before and after gzip
  decompression (streamed, so gzip bombs are refused), 50 000 URLs
  per snapshot, sitemapindex depth 2 with at most 200 child
  sitemaps, 3 redirects, 15 s connect/read timeout.

Chunked transfer encoding is refused with a fixed error (sitemaps
are static files; a chunked sitemap is reported unavailable, never
half-parsed). Everything the network touches is bounded; every
failure maps to a fixed ``SitemapError.code`` without response bytes.
"""

from __future__ import annotations

import gzip
import io as _io
import ipaddress
import re
import socket
import ssl
import time as _time
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_DOCUMENT_BYTES = 10 * 1024 * 1024
MAX_URLS = 50_000
MAX_CHILDREN = 200
MAX_REDIRECTS = 3
TIMEOUT_S = 15.0

_LOC_RE = re.compile(r"<loc>\s*(https?://[^<>\s]+?)\s*</loc>", re.IGNORECASE)
_SITEMAP_TAG_RE = re.compile(r"<sitemap[\s>]", re.IGNORECASE)


@dataclass(frozen=True)
class SitemapError(Exception):
    code: str


@dataclass(frozen=True)
class FetchedSitemap:
    url: str
    paths: tuple[str, ...]
    truncated: bool


def _public_addresses(hostname: str) -> list[str]:
    """Resolve once; every address must be globally routable."""
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SitemapError("dns_unresolvable") from exc
    addresses: list[str] = []
    for _family, _socktype, _proto, _canon, sockaddr in infos:
        ip_text = sockaddr[0]
        try:
            ip = ipaddress.ip_address(ip_text)
        except ValueError as exc:
            raise SitemapError("dns_invalid") from exc
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise SitemapError("non_public_address")
        addresses.append(ip_text)
    if not addresses:
        raise SitemapError("dns_unresolvable")
    return addresses


def _read_body(sock_file, *, content_length: int | None) -> bytes:
    if content_length is not None:
        if content_length < 0 or content_length > MAX_DOCUMENT_BYTES:
            raise SitemapError("body_too_large")
        chunks: list[bytes] = []
        remaining = content_length
        while remaining > 0:
            chunk = sock_file.read(min(65536, remaining))
            if not chunk:
                raise SitemapError("body_truncated")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    # Close-delimited body with a running cap.
    chunks = []
    total = 0
    while True:
        chunk = sock_file.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_DOCUMENT_BYTES:
            raise SitemapError("body_too_large")
        chunks.append(chunk)
    return b"".join(chunks)


def _get_once(url: str, *, allowed_host: str) -> tuple[bytes, str, str]:
    """One GET with no redirect following; returns (body, final_url, encoding)."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise SitemapError("unsupported_scheme")
    host = parts.hostname or ""
    if host.lower() != allowed_host:
        raise SitemapError("cross_host_redirect")
    if parts.port is not None and parts.port not in (80, 443):
        raise SitemapError("non_default_port")
    if (parts.scheme == "http" and parts.port == 443) or (
        parts.scheme == "https" and parts.port == 80
    ):
        raise SitemapError("scheme_port_mismatch")
    addresses = _public_addresses(host)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    target = f"{parts.path or '/'}{'?' + parts.query if parts.query else ''}"
    last_error: Exception | None = None
    for address in addresses:
        try:
            raw = socket.create_connection((address, port), timeout=TIMEOUT_S)
            break
        except OSError as exc:
            last_error = exc
    else:
        raise SitemapError("connect_failed") from last_error
    try:
        if parts.scheme == "https":
            context = ssl.create_default_context()
            sock = context.wrap_socket(raw, server_hostname=host)
        else:
            sock = raw
        with sock:
            sock.settimeout(TIMEOUT_S)
            request = (
                f"GET {target} HTTP/1.1\r\nHost: {host}\r\n"
                "User-Agent: LogCarve-sitemap/1.0\r\n"
                "Accept: application/xml, text/xml, */*\r\n"
                "Accept-Encoding: gzip\r\nConnection: close\r\n\r\n"
            )
            sock.sendall(request.encode("ascii"))
            sock_file = sock.makefile("rb")
            with sock_file:
                status_line = sock_file.readline(4096).decode("latin-1")
                try:
                    _version, status, _reason = status_line.split(" ", 2)
                    status_code = int(status)
                except (ValueError, IndexError) as exc:
                    raise SitemapError("bad_status_line") from exc
                headers: dict[str, str] = {}
                while True:
                    line = sock_file.readline(4096).decode("latin-1")
                    if line in ("\r\n", "\n", ""):
                        break
                    if ":" in line:
                        name, value = line.split(":", 1)
                        headers[name.strip().lower()] = value.strip()
                if status_code in (301, 302, 303, 307, 308):
                    location = headers.get("location", "")
                    return b"", "__redirect__:" + location, ""
                if status_code != 200:
                    raise SitemapError(f"http_{status_code}")
                if headers.get("transfer-encoding", "").lower() == "chunked":
                    raise SitemapError("unsupported_transfer")
                length_raw = headers.get("content-length")
                length = int(length_raw) if length_raw and length_raw.isdigit() else None
                body = _read_body(sock_file, content_length=length)
                return body, url, headers.get("content-encoding", "").lower()
    except (OSError, ssl.SSLError) as exc:
        raise SitemapError("transfer_failed") from exc


def _decode_body(body: bytes, encoding: str, url: str) -> bytes:
    if encoding == "gzip" or url.lower().endswith(".gz"):
        # The 10 MiB cap above applies pre-decompression; decompress
        # incrementally with the same cap so a gzip bomb cannot
        # exhaust memory (SitemapError is not OSError: the size
        # refusal below propagates instead of mapping to gzip_invalid).
        try:
            if len(body) > MAX_DOCUMENT_BYTES:
                raise SitemapError("body_too_large")
            chunks: list[bytes] = []
            total = 0
            with gzip.GzipFile(fileobj=_io.BytesIO(body)) as gz:
                while True:
                    chunk = gz.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_DOCUMENT_BYTES:
                        raise SitemapError("body_too_large")
                    chunks.append(chunk)
            return b"".join(chunks)
        except (OSError, EOFError) as exc:
            raise SitemapError("gzip_invalid") from exc
    return body


def _default_transport(url: str, *, allowed_host: str) -> tuple[bytes, str, str]:
    return _get_once(url, allowed_host=allowed_host)


#: Test seam: ``fetch_sitemap(..., transport=fake)`` serves fixture
#: bytes without sockets. Production always uses the real fetcher.
def fetch_sitemap(
    sitemap_url: str,
    *,
    transport=None,
    budget_s: float = 120.0,
) -> FetchedSitemap:
    """Fetch one sitemap or index; follows up to 3 same-host redirects."""
    parts = urlsplit(sitemap_url)
    host = (parts.hostname or "").lower()
    if not host or parts.scheme not in ("http", "https"):
        raise SitemapError("bad_sitemap_url")
    fetch = transport or _default_transport
    deadline = _time.monotonic() + budget_s
    url = sitemap_url
    paths: list[str] = []
    seen_children = 0
    queue = [url]
    depth = 0
    truncated = False
    visited: set[str] = set()
    while queue and depth <= 2:
        current_level, queue = queue, []
        for current in current_level:
            if current in visited:
                continue
            visited.add(current)
            redirects = 0
            target = current
            while True:
                if _time.monotonic() > deadline:
                    raise SitemapError("budget_exceeded")
                body, final, encoding = fetch(target, allowed_host=host)
                if final.startswith("__redirect__:"):
                    redirects += 1
                    if redirects > MAX_REDIRECTS:
                        raise SitemapError("too_many_redirects")
                    location = final[len("__redirect__:") :]
                    if not location:
                        raise SitemapError("bad_redirect")
                    if location.startswith("/"):
                        target = f"{parts.scheme}://{host}{location}"
                    elif "://" in location:
                        target = location
                    else:
                        raise SitemapError("bad_redirect")
                    continue
                break
            try:
                text = _decode_body(body, encoding, target).decode("utf-8")
            except UnicodeDecodeError as exc:
                raise SitemapError("body_not_utf8") from exc
            locs = _LOC_RE.findall(text)
            if _SITEMAP_TAG_RE.search(text):
                for child in locs:
                    if len(queue) + seen_children >= MAX_CHILDREN:
                        truncated = True
                        break
                    try:
                        child_host = (urlsplit(child).hostname or "").lower()
                    except ValueError:
                        continue
                    if child_host != host:
                        continue
                    queue.append(child)
                    seen_children += 1
            else:
                for loc in locs:
                    if len(paths) >= MAX_URLS:
                        truncated = True
                        break
                    path = _loc_to_path(loc)
                    if path is not None:
                        paths.append(path)
            if truncated:
                queue.clear()
                break
        depth += 1
    if depth > 2 and queue:
        truncated = True
    return FetchedSitemap(url=sitemap_url, paths=tuple(paths), truncated=truncated)


def _loc_to_path(loc: str) -> str | None:
    """Absolute sitemap URL to origin-form path; query/fragment dropped."""
    try:
        parts = urlsplit(loc.strip())
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    path = parts.path or "/"
    if not path.startswith("/"):
        return None
    if len(path) > 2048 or any(ord(ch) < 32 for ch in path):
        return None
    return path
