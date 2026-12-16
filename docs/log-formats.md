# Log format contract

Target MVP: one explicit **NCSA Combined** source preset, with Nginx and Apache fixtures tested against the same normalized expectations. No error-log compatibility claim.

Synthetic reference:

```text
203.0.113.20 - - [27/Oct/2026:10:15:32 +0100] "GET /missing-page HTTP/1.1" 404 153 "https://example.org/old-link" "ExampleCrawler/1.0"
```

Expected time: `2026-10-27T09:15:32Z`, original offset `+0100`; path `/missing-page`, status 404, bytes 153, Referer host `example.org`. Duration is absent and must remain `null`. Client identity becomes an HMAC pseudonym using a test-only key, never a plain IP hash.

Normalize timestamp/offset, method, request target/path, HTTP version, status, response bytes, sanitized Referer/User-Agent, source/site, client pseudonym and optional duration. Split/discard query values before persistence. Do not persist the raw reference line as product data.

Required fixture variants: IPv4/IPv6, escaped quotes, unusual whitespace/request lines, HTTP/2, missing `-`, invalid bytes, timezone changes, malformed/oversized input, missing referrer/UA, 404/5xx/429, declared/spoofed crawlers, sensitive paths and adversarial instructions in all attacker-controlled fields.

Reject invalid lines with bounded masked diagnostics and accurate accounting. Replay must not duplicate records; identical legitimate requests must remain distinct. Source identity/offset strategy needs explicit tests.

Timing extensions are later work: Nginx seconds → milliseconds; Apache `%D` microseconds → milliseconds, `%{ms}T` already milliseconds. Common, gzip, JSONL, LiteSpeed and custom Plesk formats require new presets/fixtures before claiming support. Default Combined has no latency measurement.

## T1a parity presets (2026-11-01, PAR-01)

- `common`: Common Log Format without Referer/User-Agent. Grammar-disjoint
  from Combined, so neither is ever mislabelled as the other.
- `apache_vhost_combined`: `%v` server hostname followed by Combined
  (Apache escapes apply). `other.example`-style foreign hosts are skipped
  as valid foreign lines, never counted as the configured site.
- `nginx_extended`: Combined followed by six trailing fields
  (LogWerk NginxExtended order): `host`, `cache`
  (`$upstream_cache_status`), `request_time` (seconds → ms), `mime`
  (`$sent_http_content_type`, `type/subtype`, optional `;params` with at
  most one embedded space such as `text/html; charset=utf-8`), `tls`
  (`$ssl_protocol`), and quoted `upstream_response_time` (seconds → ms,
  summed when multi-valued with an explicit component count). A leading
  vhost is Apache vhost Combined, never this preset.
- Referer handling adds a minimized path (`/old` from
  `https://example.org/old?x=1`, scheme kept only for http/https,
  credentials dropped, secrets masked) next to the existing host.
- Measured timing normalizes to milliseconds; absent stays `None`
  (never `0`); present-but-invalid rejects the line (`invalid_timing`,
  `invalid_mime`, `invalid_cache`, `invalid_tls`, `invalid_host`
  are explicit reason codes).
- gzip sources are detected by magic bytes (`1f 8b`), never the
  extension, and stream within compressed/uncompressed/ratio/member
  bounds; truncated/CRC/member-limit breaches map to fixed
  `interrupted:gzip_*` codes. Identity is logical (decompressed) bytes,
  so the same plaintext imported plain or gzipped replays.
- `auto` format resolves per file through sampled detection with
  bounded confidence over genuine parse validity (not regex shape).
  The indistinguishable Nginx/Apache Combined twins resolve to the
  configured server flavor with both candidates reported; only
  genuinely different or mixed formats fail closed. Administrator
  custom mappings (`custom-*` JSON) keep nesting-free named-group
  bodies plus a proven per-operation `regex` engine timeout
  (`custom_timeout`, no thread timers); no eval, no code.

## T1b enrichment metadata (2026-11-01, PAR-02)

- Persisted nullable metadata per event: format id, HTTP version,
  logged host, Referer scheme/path, cache status, MIME, TLS, measured
  `request_time_ms`/`upstream_time_ms`, `upstream_count` and the
  `policy_version` tag. Pre-existing rows keep all of these NULL until
  an explicit read-only-source reprocess enriches them.
- Absent upstream timing parses to `(None, None)`: no component count
  is inferred, so missing timing is never stored as `0`. A present
  single value counts one component; a multi-value list counts its
  parts. Legacy `duration_ms` stays NULL (Combined never supplies it).
- `policy_version` records the explicit parser/normalization policy
  (`t1b.1`; custom mappings append a `+custom:<sha16>` definition
  fingerprint over the pattern and timing spec). Raw custom
  configuration and secrets are never persisted; a policy change
  re-enriches on reprocess.
- Custom per-line engine timeouts keep a consecutive-streak bound plus
  an absolute per-import total and a cumulative matching-time budget,
  so adversarial lines interleaved with valid requests still abort
  with `interrupted:custom_timeout`. The terminal timed-out line is
  counted exactly once; the consumed-bytes digest stays unset.
- Rejections carry fixed `<withheld>:<reason>` markers only, never raw
  excerpts; foreign logged hosts are withheld the same way.

## T5b1 declared timestamp modes and numeric domain (2026-11-02, PAR-01)

- Custom mappings declare their timestamp mode explicitly via
  `time_format`: `combined` (default, unchanged NCSA `[..]`),
  `iso8601` (strict `YYYY-MM-DDTHH:MM:SS[.frac]` with mandatory `Z`
  or numeric `±HH:MM`/`±HHMM` offset), `epoch_s` or `epoch_ms`
  (plain second/millisecond counts under the declared unit).
  Unknown mode names fail spec load (`interrupted:custom_invalid`);
  there is no naive/host-TZ/locale guessing and no generic
  permissive parser. Naive values, space separators, lowercase `z`,
  short offsets, out-of-range fields, signed/scientific/non-finite
  epoch text and out-of-range instants (before 1970 or past
  9999-12-31T23:59:59.999999 UTC) all reject with the fixed
  `invalid_time` code.
- Accepted instants normalize to UTC at documented microsecond
  precision: ISO fractions beyond 6 digits and epoch fractions below
  the microsecond truncate (floor); equivalent spellings (`Z`,
  `+00:00`, shifted offsets, epoch seconds vs milliseconds) store one
  canonical `+00:00` instant, so journey gaps, edges, sorts, window
  comparisons and reprocess identity keep exact microsecond
  semantics (1800.000000 s continues a journey, 1800.000001 s
  starts a new one).
- The declared non-default mode participates in the custom
  definition/policy fingerprint; absent or `combined` definitions
  digest exactly the legacy bytes and keep their compatible identity.
  Regex operation deadlines, global work bounds, source-root/site/
  host-filter, replay, enrichment, private-IP and GeoIP invariants
  are unchanged.
- Response sizes (`size`/`bytes`) validate BEFORE conversion: `-`
  stays absent (`None`), `0` stays a valid zero, anything else must
  be 1–19 ASCII digits within `0..2**63 - 1`. Longer digit runs
  reject before any `int` conversion (no conversion-limit crash);
  negative, signed, decimal, non-ASCII or out-of-range tokens reject
  with the fixed `invalid_bytes` code (tokens past the generic
  captured-field budget abort with `oversized_field` first) — one
  fixed rejection per line while following valid lines still import,
  with no echoed token and nothing unbindable reaching SQLite.
  The same domain applies to presets, custom mappings, autodetect
  resolution, reprocess and future follow.
- Byte totals aggregate exact integer halves in SQL and combine them
  in exact Python integer arithmetic: ordinary and extreme totals
  (including sums beyond int64) stay exact end to end — never via
  float, never a database overflow error. Stored per-row values are
  unaffected (still nullable int64).

## P2a structured JSON presets (2026-12-16, JF-01/JF-02)

- `caddy_json`: Caddy `http.log.access` handled-request objects, one
  per line. Mapped subset: `ts` epoch seconds (int/float, fixed to
  microsecond precision), `request.method/host/uri/proto`,
  `request.headers` (`User-Agent`/`Referer` first values),
  `request.client_ip` (fallback `remote_ip`), `status`, `size`,
  `duration` seconds (float). Documented nesting ceiling is the
  `request`/`headers` levels; deeper structures are ignored, never
  traversed.
- `traefik_json`: Traefik Common Log Format JSON objects, one per
  line. Mapped subset: `StartUTC` RFC3339, `ClientHost`,
  `RequestMethod`, `RequestPath`, `RequestProtocol`,
  `RequestHost` (fallback `RequestAddr` host part),
  `DownstreamStatus`, `DownstreamContentSize`, `Duration`
  nanoseconds, `TLSVersion`. No User-Agent/Referer exists in this
  shape: both stay `None` (absent, never invented).
- Both reuse the shared Combined normalization, privacy and
  rejection machinery: HMAC pseudonyms, discarded query values,
  minimized Referers, masked secrets, nullable measured timing
  (`duration` seconds / `Duration` nanoseconds → milliseconds;
  absent stays `None`, present-but-invalid rejects with
  `invalid_timing`). `size` integers follow the same
  `0..2**63 - 1` domain (`invalid_bytes`); structural problems
  (non-object JSON, missing request block, bad client identity)
  reject as `malformed_line`. Diagnostics are fixed
  `<withheld>:<reason>` markers only.
- `auto` resolution scores both presets disjointly from the text
  grammars; fixtures live in `tests/fixtures/json/` with
  independently expected values. No error-log compatibility claim
  is made by this slice (error correlation follows as the next
  slice).

## P2b error-log envelope (2026-12-16, JF-05)

- Narrow JSONL envelope, one object per line, imported with
  `import-errors --source-id ID --site-id SITE --root ROOT
  --path REL`: `{"ts": "<strict ISO-8601>", "level":
  "debug|info|warn|warning|error|critical", "message": "<1..4000
  chars>"}`. This is not a native Nginx/Apache/Caddy/Traefik
  error-log grammar — those need their own fixture suites before
  any claim. Unknown keys are ignored, never stored.
- Messages are control-stripped and secret-masked at parse time,
  bounded to 4000 chars (`oversized_field`); structural problems
  reuse `malformed_line`/`invalid_time` with withheld diagnostics.
  Entries pair with an existing access source of the same site
  (mismatch fails before any write) and replay idempotently; the
  Requests explorer shows same-site entries within ±60 s of a 5xx
  request as candidates (never causation), admin-UI-only.
- Error messages never reach the external API, exports, model
  tools or error responses; per-site retention deletes them with
  the same cutoff as access rows. Fixture:
  `tests/fixtures/json/errors.jsonl`.
