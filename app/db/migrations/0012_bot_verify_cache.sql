-- 0012: verified bot identity cache (P3).
-- One row per client pseudonym (HMAC hex, never a raw address): the
-- verdict of the last reverse-DNS/range check. Verification runs only
-- at import/reprocess time when the site opted in — the plaintext
-- address is transient there and never persists. Readers join by
-- pseudonym; expired rows are pruned by retention and ignored on read.

CREATE TABLE IF NOT EXISTS bot_verification_cache (
    pseudonym TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    verdict TEXT NOT NULL,
    method TEXT NOT NULL,
    checked_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
