# Changelog

## Unreleased

### 2026-12-17 — v0.1.3 (no migration)

- Header controls: the language and theme dropdowns now share one nowrap group, so both sit side by side in a single row instead of stacking vertically; only the "Apply language" button may wrap below on very narrow viewports (no horizontal overflow). The language select keeps its comfortable height, the theme select stays `select-sm`. No behavior change: same GET language form, same session/CSRF logout, theme select still nameless.

### 2026-12-17 — v0.1.2 (no migration)

- Language choice persists: side-nav links, canonical URLs, HX-Push-Url targets and settings POST redirects now carry a non-English `?lang=` (English stays implicit, so default URLs are byte-identical); the `lc_lang` cookie remains the primary store. Header language dropdown enlarged from `select-sm` to a comfortable size. Regression tests: unit (`_lang_query`), integration (nav/canonical carry `lang=de`, English unchanged) and a repeatable Playwright test (select German → nav click → cookie-cleared reload stays German).
- Data Sources timezone help: both site timezone fields show a hint (`sites.timezone_hint` in all five catalogs with parity) naming the IANA `Region/City` format, UTC as the default, and that non-UTC zones only change display, never stored data. Validation unchanged (unknown zones still 400).
- Assistant model listing: after entering a provider key, Settings offers a per-provider "Load models" button hitting the new session+CSRF-protected `POST /settings/ai/models`. The server makes exactly one allowlisted native HTTPS GET per provider (Meta/OpenAI `GET /v1/models`, Gemini native `GET /v1beta/models`, Anthropic `GET /v1/models`; ADR 0004 update 2026-12-17), keyed by the typed key, the stored encrypted key or the operator env fallback — identical precedence to dispatch. Only catalog-allowlisted models are ever returned or saved; failures keep the static catalog with an honest note. No budget spent, no allowance created, keys never logged/echoed/exported. Never part of the external token API (analytics Bearer [REDACTED] get 401).
- Review: read-only security pass over the diff (two findings fixed: config-file key source honored via shared `provider_env_key`, workspace shape validated like the save path); independent second review before production use still recommended (QA-01).
- Evidence: full `tests/unit` + `tests/integration` PASS (see `docs/verification.md`); `ruff check` + `ruff format --check` clean; `npm run check:external` clean; Gitleaks 8.30.1 tree + full-history redacted, exactly the 3 reviewed false positives, adjudication PASS. E2E BLOCKED in the local sandbox (browser exits 127); covered by CI.

### 2026-12-16 — v0.1.1 (fixes only, no migration)

- Playwright E2E green in CI for the first time (**58 passed**): new `e2e` job with full Chromium (OS sandbox stays engaged, no `--no-sandbox`) plus the locked Node asset build (`npm ci`, `npm run build`, `check:external`) before the suite. Root causes fixed: git-ignored built assets (`static/js/*`, `static/fonts/*`) missing in fresh checkouts (every script 404'd as JSON, Chromium refused execution); missing favicon (single 404 per test) — now an inline data-URI favicon in `base.html`, keeping the inlined-icons contract; `name="Apply"` substring collision with the localized "Apply language" button — E2E selectors use `exact=True` (test-side, no product change).
- Stale-data alert (AL-03) settled on data timestamps: the rule judges the newest stored request, never import wall-clock; sites without stored requests stay quiet with a stated limitation. Unit + integration + E2E regression coverage.
- Dockerfile image asset gate extended (`static/js/theme.js`, both woff2 fonts).
- Evidence: Linux CI main run success — `checks` **1618 passed**, `e2e` **58 passed**; Gitleaks 8.30.1, exactly the 3 reviewed false positives, adjudication PASS.

### 2026-11-03 — First-Linux-CI portability correction (from clean `2ce8787`)

- `.github/workflows/ci.yml`: `npm run build` and `npm run check:external` now run BEFORE unit/integration tests (after `npm ci`), so the git-ignored/regenerated static JS exists when integration tests request it. Pinned actions, checksum, permissions, secret policy and triggers unchanged; no generated files committed.
- `app/web/timezones.py`: the cached display-timezone catalogue now explicitly excludes the non-portable `localtime`, `posixrules`, `posix/*` and `right/*` entries that pinned Python 3.12 still reports from some system tz databases. Every other installed key/alias is retained; fallback/default/order/cache/offset semantics unchanged.
- `tests/integration/test_web_timezones.py`: catalogue and alias tests assert the server-installed-database contract (absent aliases unoffered and safely rejected, `tz=localtime` still HTTP 400), plus a deterministic controlled-catalogue regression proving filtering and alias retention on every host.

### 2026-11-03 — Repository maintenance (docs/CI only, no application change)

- Reconciled living instructions and guides with the documented state: volatile anchors moved to `docs/current-status.md`; parity T1–T5, four provider adapters/settings/allowance and evidence revalidation recorded as implemented; scaffold-era snapshots marked historical. No `docs/verification.md` history or `docs/technical-spec.md` rewritten.
- `scripts/demo/verify_candidate.sh` derives the expected schema version from the tracked exported migration contract instead of a hardcoded value.
- New minimal CI (`.github/workflows/ci.yml`): locked `uv`/pytest/Ruff, `npm ci`/build/`check:external`, and a redacted full-history Gitleaks scan with fail-closed adjudication of exactly the three reviewed false positives (`scripts/ci/`). No browser matrix, Docker builds, provider calls or secrets.

### 2026-11-01 — Slice A traffic analysis backend (analytics completion)

- Bot catalog v3 (77 rules): 70 LogWerk `botRules` patterns/names/provider-purpose labels adapted (pinned commit `d7ab01c`, MIT retained verbatim), 5 pre-existing LogCarve IDs kept, 2 original rules added (UptimeRobot monitoring, generic suspected-automation fallback); CLI/headless/scanner → `automation_tool` remap documented.
- Ordered file-priority UA classifier shared by SQL (`classify_ua` scalar) and Python, with per-UA cache, SQL-vs-Python agreement tests and priority/boundary vectors (`Mozilla/5.0 GPTBot/1.0`, `n8n` word boundaries).
- Shared traffic/bot/category/provider/purpose/status-class/search selectors with server-validated narrowing; exact GROUP BY totals (no distinct-UA sampling), zero-filled buckets, sanitized request explorer, resources/browsers/heatmap/clients, named-bot table/detail with allowlisted sorts.
- Trusted assistant scope: method/status/path_prefix/referer_host plus traffic/bot selectors flow ChatBody → ValidatedScope → tool injection → evidence URLs; selected parents enforced, unset parents allow bounded model narrowing.
- New endpoints: `traffic/breakdown|resources|browsers|heatmap|clients`, `bots`, `bots/{rule_id}`, `requests`; review gates ANA-04/ANA-05/API-05/UI-05 recorded.

### 2026-10-31 — T9-B reinspection residuals (feature/t9-dashboard)

- Fixed populated Security narrow overflow: the client pseudonym wraps safely (`break-all`) under a localized "Client pseudonym" label; 360px fits in both themes.
- Fixed `_page_url` query building with one shared canonical query builder (no string stripping of the route path); prev/next URLs parse to exact filter keys.
- The active navigation link keeps the full current canonical filters after reload; other views keep the shared window state.
- Negative Ask browser tests match exactly one native failed-resource console entry for the deliberate 409/503 with structured source metadata; unrelated errors still fail.

### 2026-10-31 — T9-B independent-review corrections (feature/t9-dashboard)

- Fixed the Security crash on populated findings (immutable `Finding` dataclasses now render through plain view dicts) and enriched finding/crawler cards with meaning, request/error counts, inline evidence samples, window, coverage, filters and limitations; support links point at the page that actually lists the rows, never labelled complete evidence.
- Ask Send now posts through the shared `LogcarveCSRF.postJson` helper with bounded 403 recovery; chat evidence carries server-generated per-result hrefs from the single trusted formatter (`app/web/evidence.py`), and the browser renders them directly with no route map or URL builder shipped.
- Canonical URLs and HX-Push-Url targets now match each full-page route, so Errors/Security/Crawlers reload and history stay on the page; malformed query values (`status=²`, over-long hosts) return safe 400s via shared contract bounds plus a guarded filter build.
- Sample and truncation labelling throughout: agent/path evidence records shown/total counts, crawler paths note the first-50 agent cap, and the scan bounds are explicit in cards.
- Extended integration tests (populated both-rule findings, malformed 400s, per-route canonicals, href replay against actual tool result counts, >50 agents) and real-interaction browser tests (Ask success/failure/disabled with POST scope capture, Ask Apply scope flow, structured two-error console matching for the rejected window).

### 2026-10-31 — T9-B remaining views (feature/t9-dashboard)

- Added Security, Crawlers, Errors, Ask AI, Settings/API Access and Data Sources views over the shared analytics layer, with canonical filters, bounded server pagination, reproducible evidence links and read-only settings/source guidance (no upload or path input, CLI-based token administration unchanged).
- Ask AI reuses session/CSRF against the existing chat endpoint with honest disabled/unavailable states; starter questions populate only, answers render as escaped plain text, and evidence links rebuild from the server-generated tool→page contract plus the returned envelope (site, source, window, matchers, paging, bucket, tool call ID, observation time).
- The filter bar resubmits matchers, source, page size and bucket on Apply (offset resets deliberately); overview tables honor requested limit/offset with honest position notes; side-nav links adopt the newly applied shared window on every data page; failed Applies show a visible alert and keep the previous valid results.
- Extended integration tests (envelope contract, source mapping, scope preservation, paging honesty, failure wiring) and real-interaction browser tests (Ask starters/disabled send, Apply scope/nav sync, reversed-window alert, paging notes).

### 2026-10-31 — T9-A residual corrections (feature/t9-dashboard)

- Constrained intrinsic card/grid/stat/canvas widths (min-width:0 chain, bounded table scrollers, canvas bound, debounced chart re-render on resize) without clipping the page; the observation window now refreshes with partial updates.
- Fixed e2e filter flow to await the real partial response and assert displayed window plus changed data; fixed color assertions with OKLCH-aware comparison, tolerance and contrast checks.
- Corrected the narrow-window KPI expectation to the hand-derived 8 events (missing-page 09:15:32Z and the 07:14Z 500 excluded) and paired light-theme sky-600 with a slate-950 foreground so primary controls pass AA without changing the semantic palette.

### 2026-10-31 — T9-A corrections A1–A6 (feature/t9-dashboard)

- Hardened htmx configuration (no eval, local indicator CSS, no inline-style settling, no history snapshot cache, refresh-on-miss) keeping strict CSP without new exceptions.
- Normalized datetime-local filter values, canonical full-page filter URLs via HX-Push-Url, and reload/back/forward-safe filter state.
- Marked private HTML no-store, added the CSRF-refresh contract, and covered logout/history denial with regressions.
- Rebuilt narrow navigation as an overlay panel with a compact header, real menu button state and keyboard handling.
- Bound daisyUI tokens to the agreed sky/slate palette, inlined theme-aware icons, and made charts re-render with readable theme colors.
- Fixed the e2e locator to semantic roles and extended functional browser checks (real Apply, logout+Back, menu geometry, computed colors, charts, console/network).

### 2026-10-31 — T9-A dashboard shell and Overview (feature/t9-dashboard)

- Added the local locked asset pipeline (`package.json`/`package-lock.json`, Tailwind CSS 4 CLI + daisyUI 5 build, vendored htmx/Chart.js, self-hosted Inter/JetBrains Mono WOFF2, bundled Lucide SVG subset with licenses and provenance).
- Added the Jinja2 runtime dependency (pinned in `uv.lock`) and the project-local Playwright dev/browser setup for repeatable browser checks.
- Added session/CSRF-gated browser pages served from the shared analytics layer only: login (JSON to the existing admin endpoint via external JS), authenticated redirects, compact responsive navigation, one global filter bar and the Overview view (KPIs, timeline/status charts with data-table alternatives, referrer/development summaries, coverage/quality notices, honest unavailable timing).
- No second analytics engine, no model transport, no part-B views and no source/upload API.

### 2026-10-31 — external client findings route

- Corrected the external client's `findings` request to use `/api/v1/security/findings`, preserving its CLI option and JSON output key.

### 2026-10-29 — T1 project and runtime baseline (feature/t1-project-baseline)

- Reconciled the planning scaffold onto remote `main` (836769b) on a feature branch; adopted the scaffold README and replaced the remote MIT `LICENSE` with Apache-2.0 per owner decision (ADR 0002, decision 1).
- Added pinned Python 3.12 baseline (`uv`, `pyproject.toml`, `uv.lock`), minimal FastAPI composition root with `/healthz`, validated settings with required secrets and AI disabled, non-root `Dockerfile` and loopback `docker-compose.yml`.
- Added startup and configuration tests (synthetic data only). No analytics, auth, assistant or dashboard code yet.

### 2026-10-28 — planning scaffold

- Added module directories, scoped agent rules and four Muse Code project skills.
- Preserved the supplied v0.4 specification and derived MVP, architecture and acceptance documents.
- Added safe configuration examples and guidance for Muse Code sessions, MCPs and later workflows.
- Recorded the development-tool workflow and routed Muse to it from the root instructions; application/bootstrap work remains pending.
- Added a step-by-step Muse work plan with English prompts, acceptance coverage, review checkpoints and owner-controlled provider/publication steps.
- Application implementation, release validation and external account setup remain pending.
