# Agent 3 — Threat intelligence and cited research: handoff

Branch `agent/03-intel`, worktree `C:/Users/user/sentinel-wt/a03`, based on the Wave 1 base (`53b9587`).
Published interface: `docs/api/intel.md`.

## Scope completed

- Provider adapters (fixed HTTPS endpoints, strict indicator normalization, sanitized/capped parsing): VirusTotal v3
  (sha256/domain/ip), MalwareBazaar (sha256 `get_info`), URLhaus (host and opt-in full-URL lookup), AbuseIPDB (`/check`).
- Local no-network `autoruns_vt` provider reading the last autoruns scan (`module_raw("autoruns")`, `SHA-256` + `VT detection`)
  with the scan finish time as provenance (marked stale after the file TTL). No duplicate VT scanner.
- `general_search` reported `unsupported` (listed, flag unavailable); text queries are never sent or answered.
- `intel.lookup` binder: binds normalized (provider, type, value) set + credential revision per used provider, provider list
  as destination, request budget, scope; preview lists every request verbatim (method, URL, form fields, header names; keys hidden).
- Research job `intel.research`: approval re-verified inside the job, per-request outbound with `max_redirects=0`, budget
  enforced, rate-limit backoff within a research, progressive persistence, partial/cancel/timeout handling.
- Sources: immutable, deduplicated by (provider, url, content digest), resolvable via `GET /intelligence/sources/:id`,
  `evidence_refs` tracked. Contradictions preserved side by side. Standard limitations (vendor claim ≠ verified identity;
  IP reputation/CDN ≠ compromise; absence ≠ safe).
- Cache by provider + adapter version + normalized indicator; configurable TTLs (24h/6h/7d); stale served as stale without a
  request; `force_refresh` for explicit manual refresh; failures not cached; cache fallback on failed refresh.
- `intel.reputation` evidence (one row per indicator per research) when `investigation_id` is given.
- Routes (ledger §8 Intel block + one list route): see below.

## Files

All new: `sentinel/intel/{__init__,migrations,indicators,sanitize,providers,service,routes}.py`,
`tests/intel/{__init__,support,test_indicators_and_parsing,test_research}.py`, `docs/api/intel.md`, this file.
No foundation, `sentinel/app.py`, `tests/support/**` or `server.py` edits.

## Public interfaces and migrations

- Migration `200 intel_core`: tables `intel_sources`, `intel_source_refs` (FK `evidence`), `intel_cache`, `intel_research`
  (FK `investigations`; `approval_id` UNIQUE so one approval can back at most one research).
- Routes: `GET /intelligence/providers`, `POST /intelligence/providers/:id/config`, `POST /analysis/research` (202),
  `GET /analysis/research`, `GET /analysis/research/:id`, `GET /intelligence/sources/:id`, `GET /intelligence/cache`.
- Settings: `intel.providers.<id>.enabled`, `intel.cache.ttl_file_s|ttl_network_s|ttl_general_s`.
- Job type `intel.research`; binder for `intel.lookup`; credentials `intel.provider.<id>` (D7).
- Feature flags: `intel.lookup`, `intel.provider.<id>`, `intel.general_search`, `intel.binary_upload`.
- Python: `ctx.services["intel"]` → `get_source`, `get_research`, `list_research`, `list_cache`, `cached`, `providers`.

Additive fields relative to ledger §8 (no renames/removals): Provider `locality, endpoint_host, requires_credential,
adapter_version, available, reason, ttl_by_type`; research 202 body `research_id`; research `schema_version, investigation_id,
job_id, approval_id, request, error, created_at, updated_at, finished_at, provenance`; item `cached_status, assessment, error,
retry_after_s, cache_fallback, evidence_id`; item status value **`unsupported`** (for text research, as the work order requires);
source `schema_version, created_at, limitations`.

## Tests run

From the worktree root:

- `python -m unittest discover -s tests/intel -t .` → **39 tests, OK** (≈2.3 s)
- `python -m unittest discover -s tests -t . -v` → **163 tests, OK** (124 foundation/legacy + 39 intel, ≈18 s)

Coverage of the acceptance list: per-provider mocked responses (VT/MB/URLhaus/AbuseIPDB + local autoruns); 429 with
`Retry-After` and no hammering; missing credentials → `unconfigured` with zero resolver/transport calls (and approval issuance
409); conflicting sources preserved (VT vs autoruns, VT vs AbuseIPDB); fresh cache → `cached`, expired → `stale`, both without a
request, then `force_refresh`; malformed indicators/URLs rejected (unit table + routes, zero calls); redirect never followed
(including `Auth-Key`/`Key` providers); private, loopback-mixed, link-local, IPv4-mapped and cross-request rebinding answers
blocked; outbound disabled → 503 with zero calls and approval left unconsumed, and switched off mid-research → remaining lookups
`feature_unavailable`; keys absent from every persisted row, response, audit and from other providers' requests; >2 MiB
response → `payload_too_large`; indicator URL and URLs listed in responses never resolved/requested and only shown defanged;
no upload route/locked action/only tiny GET/form requests; idle app (all GET routes, config) makes zero requests; every
cited source id resolves (and an unknown one 404s), evidence ↔ source refs consistent; general research `unsupported`.

## Integration steps for the lead

1. Append `"sentinel.intel"` to `DEFAULT_PACKAGES` in `sentinel/app.py` (migration range 200–299 already in `PACKAGE_RANGES`):
   `DEFAULT_PACKAGES = (..., "sentinel.intel")`.
2. No server.py change needed. The local `autoruns_vt` provider uses `LegacyBridge.module_raw("autoruns")`.
3. Frontend (Agent 8): approval flow = `POST /approvals {action:"intel.lookup", target:{investigation_id?} | {}, params:{indicators, providers}, confirm:true}`
   → show `approval.preview` → `POST /analysis/research` with the **same** `indicators`/`providers`/`investigation_id` plus
   `approval_id`. `403 approval_required` carries `details.preview` for convenience. Render `excerpt`/`summary` strings as text
   only; `url` may be `null`.

## Transport findings for the lead (not fixed here; foundation is frozen)

1. **Custom auth headers survive cross-host redirects.** `OutboundClient.request` strips only `authorization`, `cookie`,
   `x-api-key`, `x-apikey` when a redirect changes host. abuse.ch (`Auth-Key`) and AbuseIPDB (`Key`) keys would be forwarded
   to the redirect target. Intel works around it by always passing `max_redirects=0` (tested). Suggested fix: on any
   cross-host hop keep only an allowlist of non-credential headers (`Accept`, `User-Agent`, `Content-Type`), or accept a
   `sensitive_headers=` argument.
2. The approval is consumed in `POST /analysis/research` before `jobs.submit`; if the light queue is full (429 `queue_full`) the
   approval is spent and the research row is marked `failed`. Acceptable (user re-approves) but worth knowing.
3. Outbound audit stores the request path, which for VirusTotal contains the looked-up hash/domain/IP. These are the values the
   user approved sending, so this is intended; no secrets are in paths.

## Unresolved questions

- Should research with only cached results still require an approval? Currently yes whenever a configured remote provider
  applies (the job may need to request on a cache miss or `force_refresh`). Cached data is browsable without approval via
  `GET /intelligence/cache`.
- Ledger item status enum gains `unsupported`; please record it in §8.

## Security implications

- Outbound surface: four fixed hosts, HTTPS only via the foundation client, no redirects, 2 MiB/20 s caps, gated by
  `network.outbound_enabled`, approval per research (single use, ≤5 min, bound to exact set + key revision + settings revision).
- Data sent: normalized sha256/domain/public IP; for URLs the host only unless `full_url` is chosen, and full URLs the redactor
  would alter are refused. Private/special-use names and non-global IPs are refused outright.
- Provider content is untrusted: type-checked, capped, control/bidi stripped, URL schemes defanged, provider-supplied links
  kept only if they match the provider's own report pages. Nothing from a response is fetched or executed.
- Keys: DPAPI via `ctx.credentials`; header-injection characters rejected; never returned/logged/persisted outside the
  credential store.

## Not implemented (reported, not faked)

- General research / vendor or release search: no provider; `unsupported` everywhere (`intel.general_search` unavailable).
- Binary upload / sample download: not implemented; `intel.binary_upload` stays locked. Separate-consent design (documented
  only): a dedicated action with a preview of the exact file digest/size/destination, a privacy notice per provider, explicit
  second confirmation, never batched with lookups, disabled by default — requires lead + policy changes before any code.
- VirusTotal URL-object lookups, MD5/SHA-1 indicators, MalwareBazaar/URLhaus hash-to-URL pivots, persistent cross-research
  rate-limit backoff: not implemented.
- Real provider behavior could not be verified live (see `docs/api/intel.md` §9 for every assumption).
