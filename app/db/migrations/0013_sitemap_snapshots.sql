-- 0013: sitemap reconciliation snapshots (P4).
-- One row per explicit operator refresh (never automatic), plus the
-- normalized URL set observed at fetch time. Only recent snapshots are
-- kept per site (pruned on refresh); reconciliation compares the latest
-- snapshot against imported request paths.

CREATE TABLE IF NOT EXISTS sitemap_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id TEXT NOT NULL REFERENCES sites (id),
    sitemap_url TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    url_count INTEGER NOT NULL,
    truncated INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    error_summary TEXT
);

CREATE TABLE IF NOT EXISTS sitemap_urls (
    snapshot_id INTEGER NOT NULL REFERENCES sitemap_snapshots (id) ON DELETE CASCADE,
    path TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sitemap_snapshots_site
    ON sitemap_snapshots (site_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_sitemap_urls_snapshot
    ON sitemap_urls (snapshot_id);
