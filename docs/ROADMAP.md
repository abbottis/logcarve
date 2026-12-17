# Roadmap (2026-12-16, updated 2026-12-17)

Status: R1–R3 and all R4 phases P1–P6 implemented and released
(through v0.1.3; evidence in [verification](verification.md),
anchors in [current status](current-status.md)). Remaining:
independent second security/privacy review before production,
native install proof, owner manual acceptance, deferred owner
questions below.

Scope change recorded 2026-12-16 (owner `go` on the implementation plan):
the ADR 0003 / PAR-10 "no shipped translations" rule is lifted for the
four locales below. Reason: explicit user request for de/fr/es/zh-Hans
plus a reviewable catalog-fallback design (English fallback per key,
no runtime translation service). Affected acceptance criteria: UI-01,
PAR-10. API contracts, model prompts and stored values stay English-only;
only browser UI strings ship translated.

Global constraints (any future phase, no exceptions):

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

## Still proposed, not dropped

- Journey CSV/JSON export within existing privacy labels (only the
  full-result requests export exists), local chat history with
  delete, and LiteSpeed fixtures (need real Combined output first).

## Deferred owner questions

Real Caddy/Traefik samples, crawler verification list, sitemap
refresh and alert/digest cadences, MCP transport choice (stdio).

## Non-goals

No SIEM/WAF, autonomous blocking, offensive scanning, conversion attribution, unrestricted SQL/shell, or browser file-import UI.

## Removed 2026-12-17

R1 (localization de/fr/es/zh-Hans), R2 (simplified start dashboard),
R3 (wider layout, readable Journeys table) and R4 P1–P6 (multi-site
operation, JSON access logs + error correlation, verified bots,
sitemap reconciliation, alerting + digest, read-only MCP server) were
implemented and released; their plans and implementation notes were
removed here — history lives in [verification](verification.md).
Saved views and comparison windows shipped in P5 (done).
