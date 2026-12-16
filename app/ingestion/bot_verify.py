"""Verified bot identity: forward-confirmed reverse DNS plus published ranges (P3).

Runs only at import/reprocess time behind the per-site
``bot_verify_enabled`` opt-in: the plaintext client address is
transiently available there (same frame as the T5a country hook) and
never persists — cache rows are keyed by HMAC pseudonym, never by raw
address. Readers join by pseudonym and ignore expired rows.

Verdicts stay honest: ``verified`` (forward-confirmed PTR on a
configured domain, or a hit in a configured range), ``unverified``
(DNS worked, nothing matched), ``check_unavailable`` (resolver error,
timeout, or missing config — never presented as a negative). The
resolver runs in bounded worker threads with a fixed per-call timeout
so one slow nameserver cannot stall an import; total resolutions per
run are capped.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import socket
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

VERIFIED = "verified"
UNVERIFIED = "unverified"
CHECK_UNAVAILABLE = "check_unavailable"

METHOD_RDNS = "rdns"
METHOD_RANGE = "range"
METHOD_NONE = "none"

TTL_VERIFIED = timedelta(days=7)
TTL_UNVERIFIED = timedelta(hours=24)
TTL_UNAVAILABLE = timedelta(hours=1)

DNS_TIMEOUT_S = 2.5
MAX_LOOKUPS_PER_RUN = 200
MAX_PROVIDERS = 64
MAX_MATCH_TOKENS = 32
MAX_DOMAINS = 32
MAX_RANGES = 1024


@dataclass(frozen=True)
class ProviderIdentity:
    key: str
    match: tuple[str, ...]
    domains: tuple[str, ...]
    networks: tuple[object, ...]


@dataclass(frozen=True)
class IdentityConfig:
    providers: tuple[ProviderIdentity, ...]
    dns_timeout_s: float
    max_lookups_per_run: int


def load_identity_config(path: Path) -> IdentityConfig:
    """Load and validate the operator identity file; rejects on any defect."""
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"bot identity config unreadable: {path}") from exc
    try:
        obj = json.loads(raw_text)
    except ValueError as exc:
        raise ValueError(f"bot identity config is not JSON: {path}") from exc
    if not isinstance(obj, dict):
        raise ValueError("bot identity config must be an object")  # noqa: TRY004 - operator config defects are ValueError by convention
    providers_raw = obj.get("providers")
    if not isinstance(providers_raw, dict) or not providers_raw:
        raise ValueError("bot identity config needs a non-empty providers map")
    if len(providers_raw) > MAX_PROVIDERS:
        raise ValueError("bot identity config has too many providers")
    providers: list[ProviderIdentity] = []
    for key, entry in providers_raw.items():
        if not isinstance(key, str) or not key or len(key) > 64:
            raise ValueError("bot identity provider key must be 1-64 chars")
        if not isinstance(entry, dict):
            raise ValueError(f"provider {key!r} must be an object")  # noqa: TRY004 - operator config defects are ValueError by convention
        match = entry.get("match", [])
        domains = entry.get("domains", [])
        ranges = entry.get("ranges", [])
        if (
            not isinstance(match, list)
            or not match
            or len(match) > MAX_MATCH_TOKENS
            or any(not isinstance(t, str) or not t or len(t) > 128 for t in match)
        ):
            raise ValueError(f"provider {key!r} needs 1+ match tokens")
        if (
            not isinstance(domains, list)
            or len(domains) > MAX_DOMAINS
            or any(not isinstance(d, str) or not d.startswith(".") or len(d) > 253 for d in domains)
        ):
            raise ValueError(f"provider {key!r} has bad domains")
        if not isinstance(ranges, list) or len(ranges) > MAX_RANGES:
            raise ValueError(f"provider {key!r} has too many ranges")
        networks: list[object] = []
        for cidr in ranges:
            if not isinstance(cidr, str):
                raise ValueError(f"provider {key!r} has a non-string range")  # noqa: TRY004 - operator config defects are ValueError by convention
            try:
                networks.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError as exc:
                raise ValueError(f"provider {key!r} has a bad range: {cidr!r}") from exc
        providers.append(
            ProviderIdentity(
                key=key.lower(),
                match=tuple(t.lower() for t in match),
                domains=tuple(d.lower() for d in domains),
                networks=tuple(networks),
            )
        )
    try:
        timeout = float(obj.get("dns_timeout_s", DNS_TIMEOUT_S))
        max_lookups = int(obj.get("max_lookups_per_run", MAX_LOOKUPS_PER_RUN))
    except (TypeError, ValueError) as exc:
        raise ValueError("bot identity config has bad limits") from exc
    if not 0.5 <= timeout <= 30:
        raise ValueError("dns_timeout_s must be 0.5-30")
    if not 1 <= max_lookups <= 10000:
        raise ValueError("max_lookups_per_run must be 1-10000")
    return IdentityConfig(
        providers=tuple(providers),
        dns_timeout_s=timeout,
        max_lookups_per_run=max_lookups,
    )


def match_provider(user_agent: str | None, config: IdentityConfig) -> ProviderIdentity | None:
    """Verifiable provider trigger from the claimed UA (substring match)."""
    if not user_agent:
        return None
    lowered = user_agent.lower()
    for provider in config.providers:
        if any(token in lowered for token in provider.match):
            return provider
    return None


class SocketResolver:
    """Forward-confirmed DNS with a fixed per-call timeout (bounded threads)."""

    def __init__(self, *, timeout_s: float = DNS_TIMEOUT_S, max_workers: int = 4) -> None:
        self._timeout_s = timeout_s
        self._pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=max_workers, thread_name_prefix="bot-verify"
        )
        self._closed = False

    def _call(self, func, *args):
        future = self._pool.submit(func, *args)
        try:
            return future.result(timeout=self._timeout_s), None
        except concurrent.futures.TimeoutError:
            future.cancel()
            return None, "timeout"
        except Exception:  # noqa: BLE001 - any resolver failure is unavailable, never fatal
            return None, "error"

    def reverse(self, ip: str) -> tuple[str | None, str | None]:
        """PTR hostname for an IP, or (None, reason) when unresolvable."""
        result, reason = self._call(socket.gethostbyaddr, ip)
        if result is None or not result[0]:
            return None, reason or "nxdomain"
        return str(result[0]).rstrip(".").lower(), None

    def forward(self, hostname: str) -> tuple[set[str], str | None]:
        """All A/AAAA addresses for a hostname, or (empty, reason)."""
        result, reason = self._call(socket.getaddrinfo, hostname, None)
        if result is None:
            return set(), reason or "nxdomain"
        addresses: set[str] = set()
        for _family, _socktype, _proto, _canon, sockaddr in result:
            if sockaddr and sockaddr[0]:
                addresses.add(str(sockaddr[0]).lower())
        return addresses, None

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._pool.shutdown(wait=True, cancel_futures=True)


def verify_ip(
    ip: str,
    provider: ProviderIdentity,
    resolver,
    *,
    now: datetime | None = None,
) -> tuple[str, str, datetime]:
    """Verify one address; returns (verdict, method, expires_at).

    Never raises for resolution problems: they map to
    ``check_unavailable``. Only the caller decides whether a verdict is
    displayed; an invalid IP here is a caller bug and raises.
    """
    moment = now or datetime.now(UTC)
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        raise ValueError("verify_ip needs a valid IP address") from None
    for network in provider.networks:
        try:
            if address in network:
                return VERIFIED, METHOD_RANGE, moment + TTL_VERIFIED
        except TypeError:
            continue
    hostname, _reason = resolver.reverse(ip)
    if hostname is None:
        return CHECK_UNAVAILABLE, METHOD_NONE, moment + TTL_UNAVAILABLE
    if not any(hostname.endswith(domain) for domain in provider.domains):
        return UNVERIFIED, METHOD_NONE, moment + TTL_UNVERIFIED
    addresses, forward_reason = resolver.forward(hostname)
    if forward_reason is not None:
        return CHECK_UNAVAILABLE, METHOD_NONE, moment + TTL_UNAVAILABLE
    if ip.lower() in addresses or str(address).lower() in addresses:
        return VERIFIED, METHOD_RDNS, moment + TTL_VERIFIED
    return UNVERIFIED, METHOD_NONE, moment + TTL_UNVERIFIED


@dataclass
class PendingVerdict:
    pseudonym: str
    provider: str
    verdict: str
    method: str
    checked_at: str
    expires_at: str


class BatchVerifier:
    """Per-run verification state: config, budget, cache, pending writes."""

    def __init__(
        self,
        config: IdentityConfig,
        *,
        resolver=None,
        now: datetime | None = None,
        cache: dict[str, tuple[str, str, str, str]] | None = None,
    ) -> None:
        self._config = config
        self._resolver = resolver or SocketResolver(timeout_s=config.dns_timeout_s)
        self._owns_resolver = resolver is None
        self._now = now
        self._cache = cache or {}
        self.lookups = 0
        self.cache_hits = 0
        self.pending: list[PendingVerdict] = []
        self._seen: set[str] = set()

    def close(self) -> None:
        if self._owns_resolver and isinstance(self._resolver, SocketResolver):
            self._resolver.close()

    def consider(
        self,
        user_agent: str | None,
        plaintext_ip: str,
        pseudonym: str,
        cache: dict[str, tuple[str, str, str, str]] | None = None,
    ) -> None:
        """Queue a verification unless cached, over budget, or not a trigger."""
        if pseudonym in self._seen:
            return
        self._seen.add(pseudonym)
        known = cache if cache is not None else self._cache
        if pseudonym in known:
            self.cache_hits += 1
            return
        provider = match_provider(user_agent, self._config)
        if provider is None:
            return
        if self.lookups >= self._config.max_lookups_per_run:
            return
        self.lookups += 1
        moment = self._now or datetime.now(UTC)
        try:
            verdict, method, expires_at = verify_ip(
                plaintext_ip, provider, self._resolver, now=moment
            )
        except ValueError:
            return
        self.pending.append(
            PendingVerdict(
                pseudonym=pseudonym,
                provider=provider.key,
                verdict=verdict,
                method=method,
                checked_at=moment.isoformat(),
                expires_at=expires_at.isoformat(),
            )
        )
