# Roadmap (2026-12-16, updated 2026-12-16)

Status: R1–R3 implemented in this checkout; R4 still proposed. Tests could
not run here (broken shell sandbox, see below) — CI must run the full
suite before review.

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

## R4 — Further candidates (unranked until review)

1. Saved views and comparison windows more prominent.
2. Journey CSV/JSON export within existing privacy labels.
3. Optional verified-bot checks with cache and timeouts.
4. LiteSpeed fixtures after real Combined output is verified.
5. Local chat history with delete; streaming only as P1.
6. Read-only MCP server and signed event webhooks as opt-in P1.
7. Continuous ingestion/multi-source remains P2.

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
- NOT RUN: full pytest suite, Playwright, asset build, Gitleaks. The
  sandbox shell is broken (`bwrap: loopback: Failed RTM_NEWADDR`),
  so no command could execute here. Do not treat this change as verified
  until CI runs `uv run --locked pytest`, the asset build and the
  Playwright core path.
