"""Read-only MCP server over the deterministic analytics layer (P6).

Stdio transport (``python -m app.mcp_server.server --db PATH``):
coding agents call the same numbers as the dashboard through ten
read-only tools. Auth and scoping are identical to the API
(:mod:`app.mcp_server.gate`); every tool reads through
:mod:`app.analytics.service` with the same filter contracts, so MCP
and API agree by construction. No tool mutates, imports, escalates
scope, exposes raw data or touches a model.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import ValidationError

from app.analytics import service
from app.analytics.classification import build_classifier, resolve_selector_indexes
from app.analytics.contracts import (
    AnalyticsFilter,
    ExplorerQuery,
    TimeWindow,
    TopPathsQuery,
    TopReferrersQuery,
)
from app.analytics.rules import Rule, load_rules
from app.db import alerts as alert_store
from app.mcp_server import gate
from app.mcp_server.gate import MCPGateError

DEFAULT_RULES_DIR = Path(__file__).resolve().parent.parent.parent / "config"

READ_ONLY = ToolAnnotations(read_only_hint=True, open_world_hint=False)


@dataclass
class ServerConfig:
    db_path: Path
    rules: list[Rule]


_CONFIG = ServerConfig(db_path=Path(""), rules=[])


def _load_rules(rules_dir: Path | None) -> list[Rule]:
    base = Path(rules_dir) if rules_dir is not None else DEFAULT_RULES_DIR
    return (
        load_rules(base / "bot_rules.yaml").rules + load_rules(base / "security_rules.yaml").rules
    )


def _tool_error(exc: MCPGateError) -> ToolError:
    return ToolError(f"{exc.code}: {exc.message}")


def _build_filter(
    *,
    site_id: str,
    time_from: str,
    time_to: str,
    source_id: str | None = None,
    method: str | None = None,
    status: int | None = None,
    status_class: str | None = None,
    path_prefix: str | None = None,
    path_exact: str | None = None,
    referer_host: str | None = None,
    search: str | None = None,
    client: str | None = None,
    traffic: str = "all",
    bot: str | None = None,
    category: str | None = None,
    provider: str | None = None,
    purpose: str | None = None,
    server_host: str | None = None,
    http_version: str | None = None,
    mime_type: str | None = None,
    cache_status: str | None = None,
    tls_protocol: str | None = None,
    timing_available: bool | None = None,
    upstream_available: bool | None = None,
    timing_min_ms: float | None = None,
    timing_max_ms: float | None = None,
    country: str | None = None,
    limit: int = 100,
    offset: int = 0,
    timezone: str = "UTC",
    rules: list[Rule] | None = None,
) -> AnalyticsFilter:
    """Same filter contract and validation as the API routes (P6).

    Timezone stays UTC-only like the API; unknown bot selectors are
    rejected exactly like ``_prepare`` in ``routes_analytics``.
    """
    if timezone != "UTC":
        raise ToolError("invalid_request: Only UTC is supported in this version.")
    try:
        time_from_dt = datetime.fromisoformat(time_from)
        time_to_dt = datetime.fromisoformat(time_to)
    except (TypeError, ValueError) as exc:
        raise ToolError(f"invalid_request: unparsable time window: {exc}") from exc
    try:
        filt = AnalyticsFilter(
            site_id=site_id,
            source_id=source_id,
            window=TimeWindow(time_from=time_from_dt, time_to=time_to_dt),
            method=method,
            status=status,
            status_class=status_class,  # type: ignore[arg-type]
            path_prefix=path_prefix,
            path_exact=path_exact,
            referer_host=referer_host,
            search=search,
            client=client,
            traffic=traffic,  # type: ignore[arg-type]
            bot=bot,
            category=category,
            provider=provider,
            purpose=purpose,
            server_host=server_host,
            http_version=http_version,
            mime_type=mime_type,
            cache_status=cache_status,
            tls_protocol=tls_protocol,
            timing_available=timing_available,
            upstream_available=upstream_available,
            timing_min_ms=timing_min_ms,
            timing_max_ms=timing_max_ms,
            country=country,
            limit=limit,
            offset=offset,
        )
    except ValidationError as exc:
        raise ToolError(f"invalid_request: request validation failed: {exc}") from exc
    try:
        clf = build_classifier(list(rules if rules is not None else _CONFIG.rules))
        resolve_selector_indexes(
            clf,
            bot=filt.bot,
            category=filt.category,
            provider=filt.provider,
            purpose=filt.purpose,
        )
    except ValueError as exc:
        raise ToolError(f"invalid_request: unknown bot selector: {exc}") from exc
    return filt


def _authorized(token: str, site_id: str, source_id: str | None = None):
    try:
        return gate.authorize(_CONFIG.db_path, token=token, site_id=site_id, source_id=source_id)
    except MCPGateError as exc:
        raise _tool_error(exc) from exc


mcp = MCPServer("LogCarve")


@mcp.tool(annotations=READ_ONLY)
def get_summary(
    token: str,
    site_id: str,
    time_from: str,
    time_to: str,
    source_id: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict:
    """Deterministic totals, error shares and coverage (same filter contract as /api/v1/summary)."""
    _authorized(token, site_id, source_id)
    filt = _build_filter(
        site_id=site_id,
        time_from=time_from,
        time_to=time_to,
        source_id=source_id,
        limit=limit,
        offset=offset,
    )
    try:
        with gate.open_snapshot(_CONFIG.db_path) as conn:
            return service.summarize(conn, filt, _CONFIG.rules)
    except MCPGateError as exc:
        raise _tool_error(exc) from exc


@mcp.tool(annotations=READ_ONLY)
def get_timeseries(
    token: str,
    site_id: str,
    time_from: str,
    time_to: str,
    bucket: Literal["hour", "day"] = "hour",
    source_id: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict:
    """UTC request buckets across the window, empty buckets included (same contract as /api/v1/traffic/timeseries)."""
    _authorized(token, site_id, source_id)
    filt = _build_filter(
        site_id=site_id,
        time_from=time_from,
        time_to=time_to,
        source_id=source_id,
        limit=limit,
        offset=offset,
    )
    try:
        with gate.open_snapshot(_CONFIG.db_path) as conn:
            return service.timeseries(conn, filt, bucket, _CONFIG.rules)
    except MCPGateError as exc:
        raise _tool_error(exc) from exc


@mcp.tool(annotations=READ_ONLY)
def get_top_paths(
    token: str,
    site_id: str,
    time_from: str,
    time_to: str,
    sort: str = "requests_desc",
    source_id: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict:
    """Top request paths with stable tie-breaks (same contract as /api/v1/paths/top)."""
    _authorized(token, site_id, source_id)
    filt = _build_filter(
        site_id=site_id,
        time_from=time_from,
        time_to=time_to,
        source_id=source_id,
        limit=limit,
        offset=offset,
    )
    try:
        query = TopPathsQuery(filt=filt, sort=sort)  # type: ignore[arg-type]
    except ValidationError as exc:
        raise ToolError(f"invalid_request: bad sort: {exc}") from exc
    try:
        with gate.open_snapshot(_CONFIG.db_path) as conn:
            return service.top_paths(conn, query, _CONFIG.rules)
    except MCPGateError as exc:
        raise _tool_error(exc) from exc


@mcp.tool(annotations=READ_ONLY)
def get_top_referrers(
    token: str,
    site_id: str,
    time_from: str,
    time_to: str,
    source_id: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict:
    """Top minimized referrer hosts (same contract as /api/v1/referrers/top)."""
    _authorized(token, site_id, source_id)
    filt = _build_filter(
        site_id=site_id,
        time_from=time_from,
        time_to=time_to,
        source_id=source_id,
        limit=limit,
        offset=offset,
    )
    try:
        with gate.open_snapshot(_CONFIG.db_path) as conn:
            return service.top_referrers(conn, TopReferrersQuery(filt=filt), _CONFIG.rules)
    except MCPGateError as exc:
        raise _tool_error(exc) from exc


@mcp.tool(annotations=READ_ONLY)
def get_crawlers(
    token: str,
    site_id: str,
    time_from: str,
    time_to: str,
    source_id: str | None = None,
    bot: str | None = None,
    category: str | None = None,
    provider: str | None = None,
    purpose: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict:
    """Claimed crawler activity per bot rule: claims only, never verified identities (same contract as /api/v1/crawlers)."""
    _authorized(token, site_id, source_id)
    filt = _build_filter(
        site_id=site_id,
        time_from=time_from,
        time_to=time_to,
        source_id=source_id,
        bot=bot,
        category=category,
        provider=provider,
        purpose=purpose,
        limit=limit,
        offset=offset,
    )
    try:
        with gate.open_snapshot(_CONFIG.db_path) as conn:
            findings = service.crawler_claims(conn, filt, _CONFIG.rules)
            return {
                "items": [asdict(f) for f in findings],
                "total": len(findings),
                "coverage": service.coverage_summary(conn, filt, _CONFIG.rules),
            }
    except MCPGateError as exc:
        raise _tool_error(exc) from exc


@mcp.tool(annotations=READ_ONLY)
def get_security_findings(
    token: str,
    site_id: str,
    time_from: str,
    time_to: str,
    source_id: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict:
    """Deterministic security investigation candidates with rule references (same contract as /api/v1/security/findings)."""
    _authorized(token, site_id, source_id)
    filt = _build_filter(
        site_id=site_id,
        time_from=time_from,
        time_to=time_to,
        source_id=source_id,
        limit=limit,
        offset=offset,
    )
    try:
        with gate.open_snapshot(_CONFIG.db_path) as conn:
            findings = service.security_findings(conn, filt, _CONFIG.rules)
            return {
                "items": [asdict(f) for f in findings],
                "total": len(findings),
                "coverage": service.coverage_summary(conn, filt, _CONFIG.rules),
            }
    except MCPGateError as exc:
        raise _tool_error(exc) from exc


@mcp.tool(annotations=READ_ONLY)
def query_requests(
    token: str,
    site_id: str,
    time_from: str,
    time_to: str,
    sort: str = "newest",
    source_id: str | None = None,
    status: int | None = None,
    path_prefix: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict:
    """Bounded request explorer rows, pseudonymized and minimized (same contract as /api/v1/requests)."""
    _authorized(token, site_id, source_id)
    filt = _build_filter(
        site_id=site_id,
        time_from=time_from,
        time_to=time_to,
        source_id=source_id,
        status=status,
        path_prefix=path_prefix,
        limit=limit,
        offset=offset,
    )
    try:
        query = ExplorerQuery(filt=filt, sort=sort)  # type: ignore[arg-type]
    except ValidationError as exc:
        raise ToolError(f"invalid_request: bad sort: {exc}") from exc
    try:
        with gate.open_snapshot(_CONFIG.db_path) as conn:
            result = service.request_explorer(conn, query, _CONFIG.rules)
            # Same static unit label the ExplorerResponse contract
            # carries, so MCP and API payloads match exactly.
            return {"timing_units": "milliseconds", **result}
    except MCPGateError as exc:
        raise _tool_error(exc) from exc


@mcp.tool(annotations=READ_ONLY)
def get_sitemap_reconciliation(token: str, site_id: str) -> dict:
    """Latest sitemap-vs-logged-paths reconciliation for one site."""
    _authorized(token, site_id)
    try:
        with gate.open_snapshot(_CONFIG.db_path) as conn:
            report = service.reconcile_sitemap(conn, site_id, _CONFIG.rules)
            # Project the snapshot to the API contract (no internal
            # row id), so MCP and API payloads match exactly.
            snapshot = report.get("snapshot")
            if isinstance(snapshot, dict):
                report = {
                    **report,
                    "snapshot": {
                        key: snapshot[key]
                        for key in (
                            "sitemap_url",
                            "fetched_at",
                            "url_count",
                            "truncated",
                        )
                        if key in snapshot
                    },
                }
            return report
    except MCPGateError as exc:
        raise _tool_error(exc) from exc


@mcp.tool(annotations=READ_ONLY)
def get_alert_states(token: str, site_id: str) -> dict:
    """Open alert states for one site."""
    _authorized(token, site_id)
    try:
        with gate.open_snapshot(_CONFIG.db_path) as conn:
            states = alert_store.get_states(conn, site_id)
    except MCPGateError as exc:
        raise _tool_error(exc) from exc
    return {
        "site_id": site_id,
        "states": [
            {
                "rule_id": rule_id,
                "state": entry["state"],
                "first_fired_at": entry["first_fired_at"],
                "last_fired_at": entry["last_fired_at"],
                "detail": entry["detail"],
            }
            for rule_id, entry in sorted(states.items())
        ],
    }


@mcp.tool(annotations=READ_ONLY)
def get_alert_history(token: str, site_id: str, limit: int = 100) -> dict:
    """Bounded newest-first alert event history for one site."""
    _authorized(token, site_id)
    try:
        with gate.open_snapshot(_CONFIG.db_path) as conn:
            events = alert_store.recent_events(conn, site_id, limit=limit)
    except MCPGateError as exc:
        raise _tool_error(exc) from exc
    return {"site_id": site_id, "events": events}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="LogCarve read-only MCP server (stdio)")
    parser.add_argument("--db", required=True, help="SQLite database file")
    parser.add_argument("--rules-dir", default=None, help="Rule YAML directory")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    _CONFIG.db_path = Path(args.db)
    _CONFIG.rules = _load_rules(Path(args.rules_dir) if args.rules_dir else None)
    mcp.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
