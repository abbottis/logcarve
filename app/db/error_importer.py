"""Optional error-log import pairing entries with an access source (P2b).

Reads one UTF-8 JSONL envelope file (see :mod:`app.ingestion.error_events`)
from inside an approved root — the same traversal/symlink defense as
access imports — and stores entries scoped to ``(site_id, source_id)``.
The paired access source must already exist for the site; a mismatch
fails before any write, mirroring the access-import source binding.

Replay is idempotent: ``(site, source, fingerprint, line)`` is unique,
so re-importing the same file inserts nothing new. Import accounting
lives in ``error_imports`` (never in the access ``imports`` table, so
access coverage numbers cannot shift). Error events are owned imported
data: per-site retention deletes them alongside access rows.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from app.db.database import writer_transaction
from app.db.migrations_runner import migrate
from app.db.repositories import SourceBindingError
from app.ingestion.error_events import ErrorEvent, LineRejection, parse_error_line

_CHUNK = 65536


@dataclass(frozen=True)
class ErrorImportResult:
    status: str
    lines_total: int
    lines_accepted: int
    lines_rejected: int
    records_inserted: int


def _resolve_inside_root(allowed_root: Path, relative_path: str) -> Path:
    """Approved-root resolution with traversal/symlink defense (import parity)."""
    root = allowed_root.resolve()
    if not root.is_dir():
        raise SourceBindingError(f"allowed_root is not a directory: {root}")
    candidate = (root / relative_path).resolve()
    if candidate != root and root not in candidate.parents:
        raise SourceBindingError(f"source escapes its approved root: {relative_path!r}")
    if not candidate.is_file():
        raise SourceBindingError(f"source is not a regular file: {candidate}")
    return candidate


def _fingerprint(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(_CHUNK)
            if not chunk:
                break
            size += len(chunk)
            digest.update(chunk)
    return digest.hexdigest(), size


def run_error_import(
    db: Path,
    *,
    allowed_root: Path,
    relative_path: str,
    site_id: str,
    source_id: str,
) -> ErrorImportResult:
    """Import one error envelope file; idempotent on replay."""
    migrate(db)
    resolved = _resolve_inside_root(allowed_root, relative_path)
    fingerprint, size = _fingerprint(resolved)
    now = datetime.now(UTC).isoformat()
    with writer_transaction(db) as conn:
        row = conn.execute("SELECT site_id FROM log_sources WHERE id = ?", (source_id,)).fetchone()
        if row is None:
            raise SourceBindingError(f"unknown source: {source_id}")
        if row[0] != site_id:
            raise SourceBindingError("source_site_mismatch")
        if conn.execute("SELECT 1 FROM sites WHERE id = ?", (site_id,)).fetchone() is None:
            raise SourceBindingError(f"unknown site: {site_id}")
        cursor = conn.execute(
            "INSERT INTO error_imports (site_id, source_id, file_fingerprint,"
            " file_size, started_at, status) VALUES (?, ?, ?, ?, ?, 'running')",
            (site_id, source_id, fingerprint, size, now),
        )
        import_id = cursor.lastrowid
        total = accepted = rejected = inserted = 0
        with open(resolved, "rb") as handle:
            for line_number, raw in enumerate(handle, start=1):
                total += 1
                parsed = parse_error_line(raw.rstrip(b"\r\n"), line_number=line_number)
                if isinstance(parsed, LineRejection):
                    rejected += 1
                    continue
                assert isinstance(parsed, ErrorEvent)
                before = conn.total_changes
                conn.execute(
                    "INSERT OR IGNORE INTO error_events (error_import_id, site_id,"
                    " source_id, file_fingerprint, line_number, ts_utc, level,"
                    " message) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        import_id,
                        site_id,
                        source_id,
                        fingerprint,
                        line_number,
                        parsed.timestamp_utc.isoformat(),
                        parsed.level,
                        parsed.message,
                    ),
                )
                accepted += 1
                inserted += conn.total_changes - before
        finished = datetime.now(UTC).isoformat()
        conn.execute(
            "UPDATE error_imports SET finished_at = ?, lines_total = ?,"
            " lines_accepted = ?, lines_rejected = ?, records_inserted = ?,"
            " status = 'completed' WHERE id = ?",
            (finished, total, accepted, rejected, inserted, import_id),
        )
    return ErrorImportResult(
        status="completed",
        lines_total=total,
        lines_accepted=accepted,
        lines_rejected=rejected,
        records_inserted=inserted,
    )
