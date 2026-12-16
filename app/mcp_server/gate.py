"""Authorization gate for the read-only MCP server (P6).

Mirrors the API gates in :mod:`app.api.deps` exactly — same token
store, same scope, same site/source binding, same readiness check —
so a coding agent through MCP can never read more (or less) than the
same token through the API. Failures carry the same safe codes, never
SQL, paths or credential material.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from app.api.deps import schema_supported
from app.auth.tokens import ApiToken, verify_token
from app.db.database import connect


class MCPGateError(Exception):
    """Denied or unavailable store; ``code`` matches the API codes."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass
class _GateConfig:
    db_path: Path


def authorize(db_path: Path, *, token: str, site_id: str, source_id: str | None = None) -> ApiToken:
    """Validate a Bearer token and its site/source binding (P6).

    Same checks, same order, same codes as
    ``require_analytics_token`` + ``require_token_site`` +
    ``require_token_source``: missing_token / invalid_token /
    insufficient_scope / forbidden_site / forbidden_source.
    """
    if not token or not token.strip():
        raise MCPGateError("missing_token", "A Bearer token is required.")
    plaintext = token.strip()
    if not plaintext.startswith("lc_"):
        raise MCPGateError("invalid_token", "The Bearer token is invalid, expired or revoked.")
    try:
        conn = connect(db_path, read_only=True)
    except (sqlite3.Error, OSError) as exc:
        raise MCPGateError("store_unavailable", "Data store unavailable.") from exc
    try:
        stored = verify_token(conn, plaintext=plaintext)
        if stored is None:
            raise MCPGateError("invalid_token", "The Bearer token is invalid, expired or revoked.")
        if "analytics:read" not in stored.scopes:
            raise MCPGateError("insufficient_scope", "This token lacks the analytics:read scope.")
        if stored.site_id != site_id:
            raise MCPGateError(
                "forbidden_site",
                "This token is not authorized for the requested site.",
            )
        if source_id is not None:
            try:
                row = conn.execute(
                    "SELECT site_id FROM log_sources WHERE id = ?", (source_id,)
                ).fetchone()
            except (sqlite3.Error, OSError) as exc:
                raise MCPGateError("store_unavailable", "Data store unavailable.") from exc
            if row is None or row[0] != stored.site_id:
                raise MCPGateError(
                    "forbidden_source",
                    "The requested source is not authorized for this token.",
                )
        return stored
    finally:
        conn.close()


@contextmanager
def open_snapshot(db_path: Path) -> Iterator[sqlite3.Connection]:
    """Read-only snapshot with the same readiness gate as the API.

    Raises ``MCPGateError("not_ready", ...)`` for outdated or
    structurally incomplete stores and ``store_unavailable`` when the
    store cannot be opened — mirroring ``/readyz`` + ``read_store``.
    """
    try:
        conn = connect(db_path, read_only=True)
    except (sqlite3.Error, OSError) as exc:
        raise MCPGateError("store_unavailable", "Data store unavailable.") from exc
    try:
        try:
            supported, _version = schema_supported(conn)
        except (sqlite3.Error, OSError) as exc:
            raise MCPGateError("store_unavailable", "Data store unavailable.") from exc
        if not supported:
            raise MCPGateError("not_ready", "Data store is not at the supported schema version.")
        try:
            conn.execute("BEGIN")
            yield conn
            conn.execute("COMMIT")
        except MCPGateError:
            raise
        except (sqlite3.Error, OSError) as exc:
            raise MCPGateError("store_unavailable", "Data store unavailable.") from exc
    finally:
        try:
            conn.execute("ROLLBACK")
        except (sqlite3.Error, OSError):
            pass
        conn.close()
