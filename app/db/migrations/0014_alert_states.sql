-- 0014: alerting state and event history (P5).
-- Per-site alert states (one row per currently firing rule) plus an
-- append-only event history (firings, resolutions, notification and
-- digest delivery outcomes). States are LogCarve-owned runtime data,
-- pruned with the site's effective retention like other owned data;
-- resolving deletes the state row and appends a resolved event.

CREATE TABLE IF NOT EXISTS alert_states (
    site_id TEXT NOT NULL REFERENCES sites (id),
    rule_id TEXT NOT NULL,
    state TEXT NOT NULL,
    first_fired_at TEXT NOT NULL,
    last_fired_at TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (site_id, rule_id)
);

CREATE TABLE IF NOT EXISTS alert_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id TEXT NOT NULL REFERENCES sites (id),
    rule_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    at TEXT NOT NULL,
    summary_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_alert_events_site
    ON alert_events (site_id, id DESC);
