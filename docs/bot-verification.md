# Bot identity verification (P3, 2026-12-16)

User-Agent strings are claims, never proof. LogCarve optionally checks
claimed crawlers of configured providers with forward-confirmed
reverse DNS and published IP ranges — and says honestly which of three
states each check produced:

- `verified` — the PTR hostname sits on a configured provider domain
  *and* forward-resolves to the observed address (`rdns`), or the
  address falls in a configured provider range (`range`).
- `unverified` — DNS answered but nothing matched. This is a failed
  confirmation, never proof of spoofing and never an accusation.
- `check_unavailable` — the resolver errored, timed out, or the
  provider has no usable identity data. Displayed as-is, never as a
  negative.

## Opt-in and data flow

Verification runs only when the site sets `bot_verify_enabled` to
`1` (default `0`; per-site setting on the Data Sources page). It runs
transiently at import and reprocess time — the same frame as the
country hook — because the plaintext client address exists only
there. Verdicts persist in `bot_verification_cache` keyed by HMAC
pseudonym (`pseudonym`, `provider`, `verdict`, `method`,
`checked_at`, `expires_at`); raw addresses never persist. Readers
join by pseudonym and ignore expired rows:

- verified verdicts live 7 days, unverified 24 hours, unavailable
  1 hour. Every retention run prunes expired rows.
- At most `max_lookups_per_run` resolutions (default 200) per
  import/reprocess; each call has a fixed timeout (default 2.5 s) in
  bounded worker threads. Cache hits and replayed rows cost no
  lookups.
- When the site opted in but the identity file is missing or
  invalid, imports complete with the fixed `bot_verify_unavailable`
  warning and no DNS traffic — deterministic analytics keep working.

The follow path does not verify yet; follow-ingested rows verify on
the next reprocess.

## Operator configuration

`config/bot_identity.json` (override per run with
`import --bot-identity PATH` / `reprocess --bot-identity PATH`):

- `providers.<name>.match`: lowercase UA substrings that trigger a
  check. Keep this list tight: every match token costs DNS traffic.
- `providers.<name>.domains`: officially documented PTR suffixes
  (shipped: Google `.googlebot.com`/`.google.com`, Bing
  `.search.msn.com` with source links in the file).
- `providers.<name>.ranges`: published CIDRs you paste from the
  provider docs (empty by default). Ranges are authoritative when
  present; they are never fetched over the network by LogCarve.
- AI and other crawlers: add your own provider entry with the
  vendor-documented domains/ranges. Unconfigured providers stay
  claim-only (no badge), which is the honest default.

## Display and API

- Requests explorer detail (admin UI): a badge per bot row —
  verified (green), unverified (amber), unavailable (grey) — with
  provider, method and check time plus an honesty hint. No badge
  means no check ran (feature off or provider unconfigured).
- `GET /api/v1/requests` items carry the same `bot_verification`
  object (`status/provider/method/checked_at`) or `null`; dashboard
  and API agree because both use the shared service helper.
- `verified` additionally requires provider agreement with the
  claiming rule; a contradiction degrades to `unverified`. The cache
  provider is always shown, so the basis stays inspectable.

## Review and limits

Parser/security/privacy boundary change: independent review before
release (new network egress, transient plaintext handling). What
verification is *not*: no blocking, no firewall, no attribution, no
visitor identity, and no proof about any other row from the same
network. Range lists rot — re-paste published CIDRs when vendors
update them.
