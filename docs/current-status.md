# Current status (maintained)

Volatile checkout anchors live here so standing rules do not copy them.
History stays in [verification](verification.md); scope history stays in
[decisions](decisions/README.md).

- Branch layout (target repository layout for the approved
  consolidation; the coordinator will finish it before handing
  off): `main` is the ongoing/default branch; the annotated tag
  `hackathon-submission-2026-11-03` at public commit
  `36f2d72273b75abc7822a4af7a54d19accc18e12` preserves the
  submitted snapshot; `feature/logwerk-parity-ready-2026-11-02`
  remains at that commit through the jury phase. Only that former
  default is retained; the duplicate evidence branch and old
  publication branch are being deleted now.
- Submission report: the owner has completed the video, confirmed
  that the uploaded YouTube link works, and submitted on
  2026-11-03. Submission alone claims no production readiness
  and no acceptance-test completion; the native x86-64 install
  proof and owner manual acceptance remain as recorded below,
  with no runtime authorization or allowance changes included.

- Public application source anchor:
  `d375d2743f06e3cb62a5bc574fcb79dfcec128b4` (verified current
  code on the historical branch
  `feature/evidence-revalidation-2026-11-03` at verification time:
  CI builds
  assets before tests, plus a narrow `app/web/timezones.py`
  catalogue filter excluding the non-portable
  `localtime`/`posixrules`/`posix/*`/`right/*` entries that
  pinned Python 3.12 still reports. No other application
  behavior changes). Historical baseline
  `250ff35effbf5b4aab216c7e438b8b82b3956d18` (audited public
  HEAD `7c74e3e`) is retained as history only.
- Storage schema: **14** (`0014_alert_states`; see the
  [deployment](deployment.md) readiness note).
- Implemented and released: LogWerk-parity T1–T5, four native
  AI provider adapters/settings/runtime allowance (ADR 0004), local
  evidence revalidation, and the R4 multi-site evolution P1–P6
  (multi-site, JSON presets + error correlation, verified bots,
  sitemap reconciliation, alerting + digest, read-only MCP server).
  Details in [verification](verification.md).
- Release: **v0.1.1** ([release](https://github.com/abbottis/logcarve/releases/tag/v0.1.1),
  PR #6 squash-merged to `main` as `be276b7`).
- Release: **v0.1.2** (language persistence, Data Sources timezone
  help, server-side Assistant model listing; no migration, schema
  stays **14**) — full local evidence in [verification](verification.md);
  tag `v0.1.2` with its GitHub release.
- Release: **v0.1.3** (header language/theme dropdowns side by side;
  no migration, schema stays **14**) — evidence in
  [verification](verification.md); PR #10 squash-merged to `main` as
  `81ed064`, tag `v0.1.3` with its GitHub release.
- Last application test evidence: successful Linux GitHub CI main
  [run 50041940849](https://github.com/abbottis/logcarve/actions/runs/50041940849)
  (conclusion success, merge commit `81ed064` = v0.1.3) — `checks`:
  success, `e2e`: success (full Chromium, OS sandbox engaged).
  Local header-related integration
  (`tests/integration/test_web_corrections.py` +
  `tests/integration/test_parity_t4c_web.py`): **49** PASS.
  Previous full evidence (v0.1.2 era,
  [run 49903436558](https://github.com/abbottis/logcarve/actions/runs/49903436558)):
  `checks` **1618** PASS, `e2e` **58** PASS, Gitleaks 8.30.1 with
  exactly the 3 reviewed false positives — adjudication PASS.
- Secret scan: Gitleaks 8.28.0 tree + full-history scan, redacted;
  **3** findings, all previously reviewed false positives
  (synthetic test secrets, docs prose, redacted placeholder) —
  adjudication PASS, not a zero-findings claim.
- Security/privacy review (2026-12-16, read-only, implementing
  agent): 1 medium finding fixed (unbounded gzip decompression in
  the sitemap fetcher — now streamed with the 10 MiB cap), 1 low
  finding fixed (webhook secret no longer rendered into the edit
  form; empty edit keeps the stored value), plus notes (secret at
  rest is plaintext unlike AI keys; admin POST handlers do
  synchronous network I/O within bounded budgets). An independent
  second review before production use is still recommended.
- Secret scan: full-history Gitleaks step success; raw exit 1 with
  **3** reviewed false positives, adjudication PASS — not a
  zero-findings claim.
- Demos: a fresh local demo defaults to AI-off. A separately
  authorized configured runtime may differ; never assume stored keys,
  and never claim all demos run AI-off or grant permission.
  No private runtime data or counters are recorded here.
- NOT RUN: native Linux x86-64 Docker installation proof (Linux CI
  unit execution is not install/deployment proof). The local source
  correction did not deploy and changed neither the existing demo
  image (source unchanged) nor provider keys/allowance; no
  activation authorized here. Owner manual acceptance is pending.
