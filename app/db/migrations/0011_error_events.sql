-- 0011: optional error-log correlation (P2b).
-- Error entries pair with an existing access source (site_id plus
-- source_id) and back 5xx request candidates in the admin explorer.
-- Messages are operator-supplied free text: bounded, secret-masked at
-- parse time, admin-UI-only (never API/exports/tools). No import row is
-- required for an error import to be useful; error_imports mirrors the
-- access import accounting so replay and coverage stay honest.

CREATE TABLE IF NOT EXISTS error_imports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id TEXT NOT NULL REFERENCES sites (id),
    source_id TEXT NOT NULL REFERENCES log_sources (id),
    file_fingerprint TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    lines_total INTEGER NOT NULL DEFAULT 0,
    lines_accepted INTEGER NOT NULL DEFAULT 0,
    lines_rejected INTEGER NOT NULL DEFAULT 0,
    records_inserted INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    error_summary TEXT
);

CREATE TABLE IF NOT EXISTS error_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    error_import_id INTEGER NOT NULL REFERENCES error_imports (id),
    site_id TEXT NOT NULL REFERENCES sites (id),
    source_id TEXT NOT NULL REFERENCES log_sources (id),
    file_fingerprint TEXT NOT NULL,
    line_number INTEGER NOT NULL,
    ts_utc TEXT NOT NULL,
    level TEXT NOT NULL,
    message TEXT NOT NULL,
    UNIQUE (site_id, source_id, file_fingerprint, line_number)
);

CREATE INDEX IF NOT EXISTS idx_error_events_site_ts
    ON error_events (site_id, ts_utc);
