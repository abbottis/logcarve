# Roadmap (2026-12-16, updated 2026-12-16)

Status: R1–R3 implemented; all R4 phases P1–P6 implemented
and released — v0.1.0, then v0.1.1 with the E2E suite green in CI
(**58 PASS**, full Chromium). Remaining: independent second
security/privacy review before production, native install proof,
owner manual acceptance, deferred owner questions (see R4).

Scope change recorded 2026-12-16 (owner `go` on the implementation plan):
the ADR 0003 / PAR-10 "no shipped translations" rule is lifted for the
four locales below. Reason: explicit user request for de/fr/es/zh-Hans
plus a reviewable catalog-fallback design (English fallback per key,
no runtime translation service). Affected acceptance criteria: UI-01,
PAR-10. API contracts, model prompts and stored values stay English-only;
only browser UI strings ship translated.

## R1 — Localization: de, fr, es, Simplified Chinese

Goal: translate UI strings while keeping product contracts English-first.

- Keep `config/locales/en.json` as fallback and key source.
- Add `de.json` first (spec §1.4 P1), then `fr.json`, `es.json`, `zh-Hans.json` (P2).
- Add locale selection, `lang` attribute, translated ARIA labels, locale-aware number/date formatting.
- No runtime translation service dependency.
- Affected criteria: UI-01, PAR-10.

## R2 — Simplified start dashboard (LogWerk-style)

Goal: one glanceable landing page next to existing detail pages.

- KPIs: total requests, error share, top crawler, crawler 404s, findings excerpt.
- Mini traffic timeline, top paths, top referrers, status split.
- Honest empty/partial states with coverage and limitation notes.
- Existing Overview/Security/Crawlers/Errors pages stay unchanged.
- Affected criteria: UI-02, UI-05.

## R3 — Wider layout and readable Journeys table

Goal: fix the truncated screenshot case (`Wind…`, long pseudonym column).

- Use full-width content for wide tables.
- Shorten client pseudonym display with copy/title tooltip; keep full value in detail view.
- Sticky entry-path column, wrapped timeline cells, visible horizontal-scroll affordance.
- Journey detail as expandable row or drawer.
- Playwright/desktop plus narrow-viewport check.
- Affected criteria: UI-02, UI-03, UI-05, PAR-05.

## R4 — Multi-site evolution (implemented and released, 2026-12-16)

Goal: evolve LogCarve from a single-site access-log analytics tool into an
everyday multi-site tool without weakening deterministic analytics,
privacy-by-default, offline-first operation or SQLite storage. Each phase
below is independently shippable: it lands behind its own acceptance IDs,
tests, migration notes and review, and leaves the product releasable with
chat disabled, no model key and no Internet (except the phase's own
explicitly opt-in egress).

Grounding (pre-R4 baseline — the state when this plan was written;
kept as plan history, not current): one site + one configured source
(`sites`, `log_sources`, `site_id`-scoped filters in
`app/analytics/contracts.py`, server-side token site enforcement in
`app/api/routes_analytics.py`); shared deterministic layer consumed by
dashboard, external API, stdlib client and internal AI tools
(`app/analytics/service.py`); claim-only 77-rule bot catalog
(`app/analytics/rules.py`, `classification.py`); robots/sitemap *request
counting only* (`scoped_path_count` in `app/analytics/service.py`,
`app/web/routes.py`) — no sitemap fetching or reconciliation; no JSON
access presets and no error-log claim (`docs/log-formats.md`); no
alerting, scheduler, webhook or MCP surface. Localization foundation:
central keys in `config/locales/<locale>.json`, per-key English fallback
and request-scoped locale via `app/web/locales.py` (`t()` in routes and
templates, `?lang=` over `lc_lang` cookie, `SUPPORTED_LOCALES =
en/de/fr/es/zh-Hans`); catalog parity pinned by
`tests/unit/test_locales.py`; API contracts, model prompts and stored
values stay English-only.

Global constraints (every phase, no exceptions):

- Deterministic analytics only: dashboard, API, client and MCP share the
  same numbers. No visit/visitor/session/conversion claims from access
  logs. Missing timing stays `null`/unavailable.
- Privacy by default stays: pseudonymized client addresses, discarded
  query values, minimized referrers, masked secrets. Any new data egress
  (DNS lookups, sitemap fetching, webhooks) is opt-in per site/source,
  documented, and fail-closed (egress failure degrades the feature, never
  blocks deterministic analytics).
- Everything works with AI/chat disabled, no model key and no Internet,
  except the explicitly opt-in egress features above.
- SQLite stays the storage engine unless a phase presents measured
  evidence (import/query timings, DB size, peak RAM on stated hardware at
  100k/1M rows) that it cannot work with it.
- Every phase uses the existing localization mechanism for new
  user-facing text: new central keys in `config/locales/en.json` first,
  rendered via `t()`; no hardcoded English strings in templates or
  routes; no shipped key without English fallback; API fields, errors,
  model prompts and stored values remain English-only.

Localization conflict (flagged, not planned around): the R1 catalog work
is still in flight on the same catalogs, and `test_locales.py` pins
cross-locale key parity. Every R4 phase that adds UI strings must add the
same keys to all five catalogs (`en/de/fr/es/zh-Hans`) or the parity
test fails; key naming (`nav.*`, `filter.*`, new `sites.*`, `alerts.*`,
`bots.verify.*`, `sitemap.*`, `mcp.*` prefixes) must be coordinated with
the localization work so parallel branches do not collide. Until that
coordination exists, phases land English-keys-first with placeholder
translations marked as such — never English-only UI shipped as done.

Recommended order (with reasoning): P1 → P2 → P3 → P4 → P5 → P6.

- P1 Multi-site first: P4 (per-site sitemap config) and P5 (per-site
  thresholds, per-site digest scope) both need per-site configuration
  and scoping, and P6 must inherit the final auth/scoping model. Doing
  P1 first avoids reworking every later phase. It is also the largest
  user-value step toward the stated goal and the highest-risk schema
  change, so it should land while scope is fresh, not last.
- P2 JSON/error-log second: parser-local work, independent of P3–P6,
  unblocks Caddy/Traefik users early; error correlation reuses the
  request identity it introduces.
- P3 Verified bots third: builds on the existing claim-only
  classification and is a prerequisite data-quality input for P4's
  per-crawler breakdown.
- P4 Sitemap reconciliation fourth: needs P1 (which site's sitemap) and
  benefits from P3 (verified vs claimed crawler split).
- P5 Alerts/digest fifth: needs P1 (per-site thresholds and scopes) and
  the import accounting plus follow/rotation already in the product; the
  "no new data imported" alert is only meaningful with that.
- P6 MCP last: thinnest phase — a read-only transport over the finished
  API auth/scoping model. Building it last means it is written once
  against the final contract instead of being reworked after P1.

Cross-phase risks: schema churn if P1's site-config shape is wrong
(P4/P5 build on it — keep per-site config additive and versioned);
catalog key collisions with the in-flight R1 localization work (agree
key prefixes per phase before branching); review backlog — P1, P3, P4
and P5 each need independent security/privacy review before release,
so sequence reviews instead of batching them; scope creep at P2/P4
(correlation is candidates-only, reconciliation never claims indexing —
regression to causal wording would violate ANA-03); webhook/DNS/sitemap
egress must each stay individually opt-in so one phase's approval never
implies another's.

Deferred from the previous R4 candidate list: saved views and
comparison windows shipped in P5 (bookmark flow, baseline-aware
comparison page) — done; still proposed, not dropped: Journey
CSV/JSON export within existing privacy labels (only the
full-result requests export exists), local chat history with
delete, and LiteSpeed fixtures (covered by P2
non-goals until real Combined output is verified).

### P1 — Multi-site / multi-source operation (implemented; shipped first, per plan)

Scope: several sites with separate data (`sites` rows with per-site
config: approved source roots/IDs, display timezone, retention, GeoIP and
egress opt-ins), one shared UI and API, a site switcher in the dashboard
header, and per-site configuration screens. API tokens bind to one or
more sites with server-side enforcement; the existing single `site_id`
filter contract extends to a site selector, not a second query engine.
Existing single-site installations migrate without data loss: current
rows adopt a `default` site, current tokens keep their site, current URLs
(`?site=default`) keep working.

Non-goals: multi-tenancy roles/permissions beyond current admin vs
`analytics:read` token split; cross-site aggregate analytics (each view
is one site; comparison across sites is out); continuous ingestion
beyond the existing opt-in follow; automatic site detection from log
content.

- Acceptance: MS-01 several configured sites import and query in
  isolation (no cross-site row leakage, hand-counted fixture);
  MS-02 site switcher lists exactly the authorized sites and preserves
  safe filter URL state; MS-03 tokens with one site get 401/403 on other
  sites, multi-site tokens enumerate only granted sites; MS-04
  single-site backup migrates to `default` with identical counts
  (pre/post row counts, import identities preserved, replay adds zero
  rows); MS-05 per-site config (roots, timezone, retention, egress
  opt-ins) is enforced per site and misconfiguration fails closed with a
  safe English API error.
- Tests: unit (site resolution, token-site matching, migration mapping);
  integration (cross-site denial matrix, migration idempotency on a
  synthetic single-site DB, retention scoped per site); Playwright
  (switcher flow, per-site settings, empty-site states, back/forward URL
  state). New locale keys (`sites.*`) in all five catalogs.
- Migration/rollback: forward migration (e.g. `0010_sites_config`)
  backfills `default` site and binds orphan `log_sources`; rollback is
  code rollback plus documented restore from the pre-migration online
  backup (retention/backup path already exists) — no data rewrite.
- Review: independent security/privacy review required before release
  (authorization + retention changes per `docs/security.md`).
- Open questions for the owner: maximum sites/sources to support and
  test against; whether tokens may span multiple sites or stay
  single-site; who may create sites (admin-only assumed).

### P2 — JSON access logs and error-log correlation (implemented)

Scope: structured JSON access-log presets with fixtures *before* any
support claim — Caddy first, then Traefik — mapping onto the existing
normalized row (nullable enriched fields stay NULL when the record lacks
them; missing timing stays unavailable). Optional correlation: 5xx
requests linkable to matching error-log entries (same site/source,
configurable time window, bounded result count), shown as investigation
candidates with rule/evidence references, never as proven causation.

Non-goals: LiteSpeed or other formats (still require real Combined
output verification first); general error-log analytics; claiming root
cause from correlation; WAF/CDN formats.

- Acceptance: JF-01 Caddy and JF-02 Traefik fixtures (quoting, escapes,
  IPv4/IPv6, offsets, missing/invalid fields, oversized lines) normalize
  to independently expected fields; JF-03 unknown-field tolerance and
  bounded rejection accounting (accepted/rejected counts, masked
  diagnostics); JF-04 replay of the same file adds no events while
  legitimate identical requests survive; JF-05 error correlation shows
  only window-matched candidates with explicit window/coverage notes and
  never blocks when no error log is configured.
- Tests: parser fixture suites per preset (hand-verified expectations,
  never implementation-repeating assertions) following
  `tests/AGENTS.md`; integration (import idempotency, rejection counts);
  Playwright only if the Requests explorer gains correlation affordances
  (new keys via `t()`).
- Migration/rollback: additive parser presets + nullable columns only;
  no migration of existing rows; rollback is code rollback (new presets
  simply stop being offered).
- Review: independent review required (parser change per
  `docs/security.md`); adversarial JSON payloads (deep nesting,
  huge values, invalid bytes) must not exhaust memory or leak into
  errors/API.
- Open questions: exact Caddy/Traefik log formats deployed by the
  owner's sites (need real redacted samples to build fixtures against);
  error-log retention window and size cap.

### P3 — Verified bot identity, honest uncertainty (implemented)

Scope: distinguish claimed User-Agent identity from verified crawlers
for major search and AI crawlers: reverse-DNS checks plus published IP
ranges of the accepted crawlers, with results cached (bounded TTL,
SQLite-backed, per-IP + per-range), working offline-degraded (stale
cache or `unverified` when DNS/ranges are unreachable or not opted in).
UI/API wording keeps three states — `verified`, `unverified`,
`check_unavailable` — and never presents an unverified claim as fact;
existing claim-only wording stays where verification did not run.

Non-goals: verifying every bot in the 77-rule catalog; blocking or
challenging traffic based on verification; treating verification as
attribution or security proof; any new blocking/firewall behavior.

- Acceptance: BV-01 verified Googlebot/Bingbot-style cases via fixture
  DNS + range data pass; BV-02 spoofed UA on non-matching IP stays
  `unverified` with the claim shown as claimed; BV-03 DNS/range outage
  yields `check_unavailable`, never a false negative, with cache reuse
  inside TTL; BV-04 no verification traffic happens unless the site
  opted in (default off; packet-level or fake-resolver proof); BV-05
  cache bounds hold (max rows/age, eviction under synthetic load).
- Tests: unit (range matching incl. IPv4/IPv6, TTL/expiry, wording
  states) with fake DNS resolvers and fixture range files — never live
  DNS in tests; integration (opt-in gate, offline-degraded path with
  chat off and no Internet); Playwright for the verified/unverified
  badges and explanatory notes (locale keys `bots.verify.*`).
- Migration/rollback: new cache table + per-site opt-in flag defaulting
  off; existing classifications unchanged; rollback is flag-off plus
  code rollback (cache table simply unused).
- Review: independent security/privacy review required (new network
  egress: DNS/range fetching is operator data leaving the host; fail-
  closed behavior and cache poisoning resistance must be reviewed).
- Open questions: which crawlers to verify first (major search + named
  AI crawlers assumed); range-list update cadence and source of truth;
  acceptable DNS timeout/retries.

### P4 — Sitemap and robots.txt reconciliation (implemented)

Scope: ingest a sitemap (including sitemap indexes, bounded fetch depth
and size, gzip-aware) per opted-in site on an explicit refresh action —
never an automatic crawler — and report: URLs never crawled, crawled
URLs missing from the sitemap, and sitemap URLs returning errors or
redirects (from observed log statuses), broken down by crawler where
the data supports it (verified vs claimed split reuses P3 states).
Reports carry fetch time, sitemap URL, entry counts, coverage and
staleness notes.

Non-goals: automatic sitemap submission to search engines; interpreting
rankings or indexing from the data; crawling the site beyond the
declared sitemap URLs; JavaScript rendering or authenticated sitemap
fetches.

- Acceptance: SX-01 sitemap index (nested, gzipped entries up to
  documented bounds) parses to the expected URL set from fixtures;
  SX-02 never-crawled / missing-from-sitemap / error-redirect reports
  match hand-counted log+sitemap fixtures; SX-03 per-crawler breakdown
  degrades honestly when crawler attribution is claimed-only; SX-04
  oversized/circular/malformed sitemaps are refused with bounded safe
  errors and no partial silent state; SX-05 no fetch occurs without
  explicit per-site opt-in and action.
- Tests: unit (index recursion limits, gzip handling, URL normalization
  vs logged paths incl. query-stripping consistency); integration (fetch
  against a local fake HTTP server — never the public Internet — plus
  offline-degraded path); Playwright for the reconciliation page,
  refresh action, empty/stale states (locale keys `sitemap.*`).
- Migration/rollback: new per-site sitemap config + fetched-snapshot
  table; deterministic analytics untouched; rollback is code rollback
  (snapshots ignored by older code).
- Review: independent security/privacy review required (new egress:
  operator-configured URL fetching; SSRF defense — only the configured
  sitemap host is fetched — must be reviewed).
- Open questions: refresh cadence (manual-only vs scheduled — manual
  assumed); snapshot history depth; whether redirect chains resolve one
  hop or fully.

### P5 — Alerting and periodic digest (implemented)

Scope: threshold- and baseline-based alerts computed deterministically
from the same analytics layer (error-rate spikes, 404 spikes, new AI
crawler appearance, and "no new log data imported" as a first-class
alert), evaluated on a bounded schedule or on import completion, plus a
scheduled summary digest. Delivery is webhook only (operator-configured
URL per site, signed payload, bounded retries, redacted logs), with
per-alert state (new/ongoing/resolved) and an alert history page. No
automatic firewall or server mutation — alerts notify, nothing acts.

Non-goals: SIEM integration, paging/escalation policies, e-mail/SMS
transports, auto-blocking, custom user-scripted rules (fixed rule set
with per-site thresholds).

- Acceptance: AL-01 each rule fires and resolves on hand-counted
  fixtures at exact boundary values; AL-02 baseline rules compare
  against the documented window and state the window in the payload;
  AL-03 stale-data alert fires when the newest stored request is older
  than the configured window (data timestamps, never import wall-clock:
  importing an old file is not fresh data) and stays quiet while data is
  fresh or no requests exist yet; AL-04 webhook payload is
  signed, contains only minimized analytics (no raw lines, original
  IPs, query values, secrets) proven by capture tests; AL-05 failures
  (webhook down, egress disabled) fail closed with visible alert-state
  backlog and zero impact on dashboard/API; AL-06 digest content equals
  the dashboard numbers for the same window (cross-consumer equality).
- Tests: unit (rule evaluation incl. boundary values, signature
  generation/verification); integration (schedule tick with controlled
  clock, opt-out default-off, webhook capture asserting forbidden-data
  absence, chat-off/offline operation); Playwright (alert list/history,
  threshold forms with CSRF, empty states).
- Migration/rollback: new rules/state tables + per-site threshold
  config defaulting to disabled; rollback is disable-all plus code
  rollback (fired history remains inspectable).
- Review: independent security/privacy review required (new egress with
  signed payloads; threshold/permission model — who configures, who
  views — plus retention of alert history).
- Open questions: evaluation cadence and digest schedule options;
  webhook retry/backoff budget; whether the digest is per site or may
  cover several granted sites.

### P6 — Read-only MCP server on the existing API (implemented)

Scope: a read-only MCP server exposing the same deterministic numbers
as the dashboard: tool-per-endpoint (or tool-per-analysis) over the
existing analytics service with the identical auth and scoping model
(scoped Bearer tokens, server-side site/time/bound checks, no new data
paths). Coding agents querying it see exactly the API numbers; model
failure or MCP unavailability leaves dashboard/API untouched.

Non-goals: a general-purpose MCP product server; writable tools;
new analytics surface (any new number ships in the API first); separate
permission model; MCP over new transports beyond what the deployment
already serves.

- Acceptance: MC-01 every MCP tool returns byte-identical numbers to
  the matching API call for the same scope (cross-consumer equality
  suite); MC-02 missing/invalid/expired/revoked tokens, missing scope
  and cross-site access are denied exactly like the API; MC-03 no tool
  can mutate, import, escalate scope, expose raw data or proxy a model
  (negative suite mirroring API-04); MC-04 MCP works with chat disabled
  and no model key; MC-05 tool schemas and errors are versioned and
  documented alongside `docs/external-api.md`.
- Tests: integration (MCP tool ↔ API equality across representative
  scopes incl. empty/partial datasets; full negative auth matrix);
  no Playwright (no browser surface; document the client setup instead).
- Migration/rollback: additive transport only, no schema change;
  rollback is code rollback (tokens and data untouched).
- Review: independent review required (authorization change per
  `docs/security.md` — new transport over the same gate must prove it
  cannot widen it).
- Open questions: MCP transport binding in the current Compose layout
  (stdio vs local HTTP); tool granularity (one per endpoint vs grouped
  analyses).

## Non-goals

No SIEM/WAF, autonomous blocking, offensive scanning, conversion attribution, unrestricted SQL/shell, or browser file-import UI.

## Implementation notes (2026-12-16)

- R1: `app/web/locales.py` holds the allowlist (`en/de/fr/es/zh-Hans`),
  per-key English fallback and a request-scoped locale (`ContextVar`).
  `app/api/app.py` pins the locale per request (`?lang=` wins over the
  `lc_lang` cookie) and persists the choice. The header form is plain GET
  with no JS/build step. `tests/unit/test_locales.py` pins resolution and
  catalog parity; web integration tests cover chooser, query/cookie
  behavior, `/start` and the Journeys table.
- R2: `GET /start` + `GET /partials/start` reuse `_overview_context`
  (same filters, same privacy rules); new `start.html` /
  `start_content.html` show KPIs, top-5 lists, claims and findings only.
- R3: Journeys page renders full-width (`wide`), the entry column is
  sticky, client pseudonyms show shortened with the full value in the
  title/tooltip and detail view, plus an explicit horizontal-scroll note.
- R4 (2026-12-16): P1–P6 implemented, each phase committed
  separately; released as v0.1.0 (PR #4, merge `5711956`), followed
  by v0.1.1 (PR #6, squash-merge `be276b7`): E2E suite green in CI
  for the first time (**58 PASS**, full Chromium, sandbox engaged),
  stale-data alert settled on data timestamps (AL-03), inline
  favicon, extended image asset gate.
  Evidence: Linux CI main run success — **1618** checks PASS,
  **58** e2e PASS, Ruff/format gates PASS, Gitleaks 8.30.1 with only
  the 3 reviewed false positives. Security/privacy review done
  read-only by the implementing agent (gzip-bomb and secret-prefill
  findings fixed with regression tests); independent second review
  before production still recommended.
- E2E runs in CI; local runs stay BLOCKED (VPS sandbox, no root for
  the browser sandbox). Owner questions deferred: real
  Caddy/Traefik samples, crawler list, sitemap refresh cadence,
  alert/digest cadence.
