-- 0010: per-site settings for multi-site operation (P1).
-- Key/value overrides scoped to one site; unknown keys are rejected in
-- code (see app/db/site_settings.py), never here. Existing sites keep
-- working: no row is required for a site to use global defaults.
-- Egress opt-ins (bot verification, sitemap fetch, alert webhooks)
-- default to off and are enforced by their feature, never by this table.

CREATE TABLE IF NOT EXISTS site_settings (
    site_id TEXT NOT NULL REFERENCES sites (id) ON DELETE CASCADE,
    key TEXT NOT NULL,
    value TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (site_id, key)
);
