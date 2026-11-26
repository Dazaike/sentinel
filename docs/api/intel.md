# Sentinel v1 intel — threat intelligence and cited research (Agent 3)

Package `sentinel.intel` (migrations 200–299). Bounded, user-initiated, approved lookups against fixed provider
endpoints, normalized into citable sources, cached, and written to investigations as `intel.reputation` evidence.
All routes are under `/api/v1` and follow the foundation conventions (`docs/api/foundation.md`). Examples use
synthetic fixture data (hash of a harmless fixture string, `93.184.216.34`, `*.example.com`) and shortened IDs.

## 1. What is sent where

| Provider id | Locality | Indicator types | Request (fixed endpoint) | Auth header | Credential name |
|---|---|---|---|---|---|
| `virustotal` | remote | sha256, domain, ip | `GET https://www.virustotal.com/api/v3/{files\|domains\|ip_addresses}/<value>` | `x-apikey` | `intel.provider.virustotal` |
| `malwarebazaar` | remote | sha256 | `POST https://mb-api.abuse.ch/api/v1/` form `query=get_info&hash=<sha256>` | `Auth-Key` | `intel.provider.malwarebazaar` |
| `urlhaus` | remote | domain, ip, url | `POST https://urlhaus-api.abuse.ch/v1/host/` form `host=<host>`; `POST .../v1/url/` form `url=<url>` (full-URL mode only) | `Auth-Key` | `intel.provider.urlhaus` |
| `abuseipdb` | remote | ip | `GET https://api.abuseipdb.com/api/v2/check?ipAddress=<ip>&maxAgeInDays=90` | `Key` | `intel.provider.abuseipdb` |
| `autoruns_vt` | local (no network) | sha256 | reads `LegacyBridge.module_raw("autoruns")` (`SHA-256` + `VT detection` columns of the last autorunsc `-vt` scan) | – | – |
| `general_search` | remote | text, sha256 | `POST https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent` JSON body with a fixed instruction, the query and the `google_search` grounding tool | `x-goog-api-key` | `intel.provider.general_search` |

Guarantees (each covered by `tests/intel`):

- Requests go only through `ctx.outbound.request(..., policy="public", max_redirects=0)`: HTTPS, DNS validated and pinned,
  private/loopback/link-local/rebinding answers blocked, response capped (2 MiB per provider), 20 s timeout, every hop audited
  with purpose `intel.lookup <provider> <type>`. Provider redirects are never followed (a 3xx becomes item error
  `outbound_blocked`/`redirect_limit`), so API keys can never be forwarded to another host.
- Only strictly normalized indicator values are sent, in the fixed path segment / query parameter / form field above.
  Indicator URLs and URLs found in provider responses are never fetched or resolved; listed URLs are shown only
  defanged (`hxxp://host[.]tld/...`). Source `url`s are provider report pages built by the adapter (or a provider reference
  that matches the provider's own report-page pattern) — never an indicator URL.
- Nothing is uploaded (no file bytes, no multipart, no sample download). `intel.binary_upload` stays locked by policy.
- No request happens at startup, idle, or from any GET; only inside an `intel.research` job started by
  `POST /analysis/research` with a consumed `intel.lookup` approval. No automatic refresh.
- API keys live only in `ctx.credentials` (DPAPI); they appear only in the provider's own auth header of the
  outgoing request and never in responses, previews, audit, job rows, research, sources, cache or evidence.

## 2. Indicators

Request shape: `{"type": "sha256"|"domain"|"ip"|"url"|"text", "value": str, "mode"?: "host"|"full_url"}` (mode: url only).

| type | normalization | rejected (422 `validation_failed`, `details.errors[].code`) |
|---|---|---|
| `sha256` | trimmed, lower-case 64 hex | `invalid_sha256` |
| `domain` | IDNA (punycode), lower-case, trailing dot removed, ≥2 labels, `[a-z0-9-]` labels ≤63, ≤253 total | `invalid_domain`; special-use/private TLDs (`localhost local localdomain internal intranet lan home corp private arpa test invalid example onion alt`) → `non_public_domain` |
| `ip` | canonical (compressed) form | `invalid_ip` (incl. zone ids, leading zeros, integer forms); any non-global address (private, loopback, link-local, CGNAT, documentation, reserved, mapped/embedded private) → `non_public_ip` |
| `url` | `http(s)` only; userinfo and fragment stripped; host validated as domain/ip above. **`mode:"host"` (default)** sends only the host and the item's indicator becomes `{"type":"domain"\|"ip","value":host,"derived_from":"url"}`. `mode:"full_url"` sends `scheme://host[:port]/path[?query]` exactly as shown in the approval preview, where `path` has every `;params` path parameter removed (`/a;jsessionid=X/b` → `/a/b`) and `query` keeps only allow-listed parameters (`id file filename name page type format ext v ver version lang dl download`, case-insensitive) whose value is 1–40 chars of `[A-Za-z0-9._-]`; every other parameter is dropped (host + path only by default) | `invalid_url` (whitespace/control/backslash/quotes, bad port, no host, >2048 chars, other schemes), `sensitive_url` (any query parameter whose decoded name, split into tokens on punctuation, camelCase and digit boundaries, has a token equal to a secret word — `auth token secret pass passwd password pwd key sig signature session sess sessid sid code cred credential jwt bearer cookie otp nonce ticket hmac saml oauth sso csrf access login user username mail email phone account private` and close variants — or containing a secret root `token secret passw pwd sessid sessionid apikey accesskey privatekey signature credential jwt bearer cookie csrf xsrf oauth saml`; so `access_token`, `X-Amz-Signature`, `sessionToken`, `PHPSESSID` are refused while `keyword`, `side`, `codec`, `design` are just dropped; or a full URL the redactor would alter: emails, profile paths, user/computer names, private IPs — use host mode) |
| `text` | whitespace collapsed, 1–200 printable chars | `invalid_text`; a path (`C:\`, UNC, `%VAR%`, `\Users\`) or text the redactor would alter (user/computer names, credentials, emails, private addresses) → `sensitive_text`. Sent only to `general_search` |

Indicators are deduplicated after normalization (e.g. upper/lower-case hashes are one indicator). Limits: 1–25 indicators,
1–10 providers, ≤60 remote lookups per research.

## 3. Routes

### `GET /intelligence/providers`
`{"items": [Provider], "page": {...}}`. Provider:

```json
{"id": "virustotal", "name": "VirusTotal", "locality": "remote", "endpoint_host": "www.virustotal.com",
 "indicator_types": ["sha256", "domain", "ip"], "requires_credential": true, "adapter_version": "vt-v3.1",
 "terms_note": "VirusTotal API v3 (personal API key). Public keys are for non-commercial use ...",
 "enabled": true, "has_credential": true, "configured": true, "available": true,
 "reason": "configured; lookups need an intel.lookup approval and network.outbound_enabled",
 "ttl_s": 21600, "ttl_by_type": {"sha256": 86400, "domain": 21600, "ip": 21600}}
```

`configured` = enabled ∧ has_credential ∧ credential store available (local provider: enabled). `ttl_s` is the shortest TTL that
applies to the provider (ledger field); `ttl_by_type` gives each. `general_search` (Web search, Gemini) is a normal remote provider: disabled until enabled with a Google AI Studio key.

### `POST /intelligence/providers/:id/config`
Body `{"enabled"?: bool, "api_key"?: str (8–512 printable ASCII, no spaces/CR/LF), "clear_api_key"?: bool}` (max 8 KiB).
Returns the Provider object (never the key). `api_key` → `ctx.credentials.set("intel.provider.<id>", key)`; without DPAPI
→ 503 `feature_unavailable`. `enabled` writes setting `intel.providers.<id>.enabled` (bumps the settings revision, which
invalidates outstanding approvals). Local provider rejects `api_key` (422); unknown id → 404.

### `POST /approvals` with action `intel.lookup` (foundation route, intel binder)

```json
{"action": "intel.lookup", "target": {"investigation_id": "inv_01a2…"}, "confirm": true,
 "params": {"indicators": [{"type": "sha256", "value": "37c5a59f…c911"}, {"type": "ip", "value": "93.184.216.34"}],
            "providers": ["virustotal", "abuseipdb", "autoruns_vt"]}}
```

`target` is `{}` (scope `intel:adhoc`) or `{"investigation_id"}` (scope `investigation:<id>`; 404 if unknown). The binder
re-normalizes and binds: `target_digest` = digest of the sorted remote `(provider, type, value)` set **plus each used
provider's credential `updated_at`** (a key change invalidates the approval, reason `changed`), `destination` = sorted remote
provider ids, `budget = {"max_requests": <remote lookups>}`, `config_revision` = settings revision (provider enable flags,
TTLs, `network.outbound_enabled`). 409 `conflict` if nothing would be sent (no configured remote provider applies); 422 for
invalid indicators. Response preview (exactly what is sent to whom):

```json
"preview": {"action": "intel.lookup", "summary": "3 lookup request(s) to api.abuseipdb.com, www.virustotal.com",
  "requests": [
    {"provider": "virustotal", "provider_name": "VirusTotal", "host": "www.virustotal.com", "method": "GET",
     "url": "https://www.virustotal.com/api/v3/files/37c5a59f…c911", "path": "/api/v3/files/37c5a59f…c911", "query": null,
     "form_fields": {}, "sends": {"type": "sha256", "value": "37c5a59f…c911"},
     "headers": ["x-apikey: <your VirusTotal API key, not shown>", "Accept: application/json"]},
    {"provider": "abuseipdb", "host": "api.abuseipdb.com", "method": "GET",
     "url": "https://api.abuseipdb.com/api/v2/check?ipAddress=93.184.216.34&maxAgeInDays=90", "...": "..."}],
  "local_lookups": [{"provider": "autoruns_vt", "indicator": {"type": "sha256", "value": "37c5a59f…c911"}}],
  "not_sent": [{"provider": "malwarebazaar", "indicator": {...}, "reason": "no API key configured"}],
  "never_sent": ["files or file bytes", "paths, command lines, user or computer names",
                 "full URLs unless listed above as a url form field", "your API keys (sent only in the provider's own auth header)"],
  "redirects": "provider redirects are never followed", "outbound_enabled": true, "limitations": []}
```

TTL 300 s. Every request also sends `User-Agent: Sentinel-intel/1` (and `Content-Type: application/x-www-form-urlencoded`
for abuse.ch form posts).

### `POST /analysis/research`
Body (max 128 KiB):
```json
{"investigation_id": "inv_01a2…", "indicators": [...], "providers": ["virustotal", "abuseipdb", "autoruns_vt"],
 "force_refresh": false, "approval_id": "apv_01a2…"}
```
Order of checks: schema → indicator normalization (422) → investigation exists (404) → if any remote lookup is planned:
`network.outbound_enabled` must be true (503 `feature_unavailable`, approval left unconsumed, zero network calls), then
`approval_id` required (403 `approval_required` with `details.preview`, `details.target`, `details.params`) and consumed with
the same `target`/`params` (403 `approval_invalid`, `details.reason` `changed|stale|wrong_scope|consumed|expired|…`).
Research with only local/unconfigured lookups needs no approval and no outbound.

`202 {"job": Job, "estimate": {"max_requests": 3, "local_lookups": 1, "seconds": null, "cost": null, "price_known": false, "note": "…"},
"research_id": "rsr_01a2…"}`. Job type `intel.research` (light pool, 900 s timeout), `result_refs: [{"kind": "research", "id"}]`.
Job ends `partial` when any lookup failed or was rate-limited, `blocked` if the approval check fails inside the job.

### `GET /analysis/research/:id` (and `GET /analysis/research?investigation_id=&limit=&offset=`)

```json
{"schema_version": 1, "id": "rsr_01a2…", "status": "completed", "investigation_id": "inv_01a2…", "job_id": "job_01a2…",
 "approval_id": "apv_01a2…",
 "request": {"indicators": [{"type": "sha256", "value": "37c5…"}, {"type": "ip", "value": "93.184.216.34"}],
             "providers": ["virustotal", "abuseipdb", "autoruns_vt"], "force_refresh": false},
 "items": [
  {"indicator": {"type": "sha256", "value": "37c5…"}, "provider": "virustotal", "status": "ok", "cached_status": null,
   "assessment": "flagged", "fetched_at": "2026-01-01T00:00:00.000Z", "expires_at": "2026-01-02T00:00:00.000Z", "stale": false,
   "summary": {"known": true, "last_analysis_stats": {"malicious": 5, "suspicious": 0, "undetected": 60, "harmless": 0, "...": 0},
               "engines_total": 70, "malicious": 5, "suspicious": 0, "last_analysis_at": "2026-01-01T00:00:00.000Z",
               "reputation": 0, "meaningful_name": "fixture.exe", "type_description": "Win32 EXE", "size": 1234,
               "threat_label": null, "first_submission_at": null, "names_count": 1},
   "source_ids": ["src_01a2…"], "error": null, "retry_after_s": null, "cache_fallback": false, "evidence_id": "ev_01a2…"},
  {"indicator": {"type": "ip", "value": "93.184.216.34"}, "provider": "abuseipdb", "status": "ok", "assessment": "not_flagged",
   "summary": {"known": true, "abuse_confidence_score": 0, "total_reports": 0, "usage_type": "Content Delivery Network", "...": "..."},
   "source_ids": ["src_01a2…"], "...": "..."},
  {"indicator": {"type": "sha256", "value": "37c5…"}, "provider": "autoruns_vt", "status": "unconfigured",
   "error": {"code": "no_scan", "message": "no completed autoruns scan is available (run the Autoruns module)"}, "...": "..."}],
 "contradictions": [
  {"indicator": {"type": "ip", "value": "93.184.216.34"}, "kind": "provider_disagreement",
   "flagged_by": [{"provider": "virustotal", "source_ids": ["src_…"], "fetched_at": "…", "stale": false}],
   "not_flagged_by": [{"provider": "abuseipdb", "source_ids": ["src_…"], "fetched_at": "…", "stale": false}],
   "note": "Providers disagree. Both claims are preserved; neither is verified, and they may reflect different times, engines or data sets."}],
 "limitations": ["Provider results are third-party claims (trust_class external_claim), not verified facts.",
   "A hash match means the provider has seen a file with the same bytes; vendor claims are not verified binary identity of the local file, and file identity is not runtime identity.",
   "IP/domain reputation and shared hosting or CDN use are not proof of compromise.",
   "Absence from a provider's data set (not_found) is not evidence that an indicator is safe.",
   "Contradicting provider claims are preserved side by side; nothing is averaged or overridden."],
 "error": null, "created_at": "…", "updated_at": "…", "finished_at": "…",
 "provenance": {"source": "intel", "tool": "sentinel.intel", "tool_version": "1", "collected_at": "…"}}
```

Research `status`: `queued | running | completed | partial | cancelled | failed | blocked | interrupted` (job state is merged
in if the job ended without updating the record, e.g. after a restart).

Item `status` (ledger values):

| status | meaning | request made? |
|---|---|---|
| `ok` / `not_found` | fresh provider answer (`not_found` = provider has no record; `assessment:"unknown"`, never "clean") | yes (local provider: no) |
| `cached` / `stale` | served from cache (`cached_status` = the cached `ok`/`not_found`; `stale:true` once `expires_at` passed) | no |
| `rate_limited` | HTTP 429 / quota; `retry_after_s` from `Retry-After` (seconds or HTTP date) or `X-RateLimit-Reset`; later lookups to that provider in the same research are not attempted | first one only |
| `unconfigured` | provider disabled, no key, credential store unavailable, or (local) no autoruns scan | no |
| `error` | `error.code`: `outbound_blocked` (+`reason`), `payload_too_large`, `upstream_timeout`, `upstream_error`, `feature_unavailable` (outbound switched off mid-run), `provider_auth_failed` (401/403 or abuse.ch auth status), `provider_rejected_indicator`, `provider_error`, `bad_response`, `response_mismatch` (provider answered about a different object), `upstream_status`, `budget_exceeded` | maybe |

When a `force_refresh` request fails and a cache entry exists, the item keeps the failure `status`/`error` but carries the
cached `summary`/`source_ids` with `cache_fallback: true` and the cache's `stale` flag. `assessment` ∈ `flagged | not_flagged |
unknown` (heuristics below). Contradictions: same indicator flagged by one provider and `not_flagged` by another.

Assessment heuristics (raw values are always in `summary`): VirusTotal `malicious+suspicious > 0` → flagged, otherwise
not_flagged when engine results exist; MalwareBazaar listing → flagged; URLhaus host with ≥1 listed URL / listed URL →
flagged; AbuseIPDB `abuseConfidenceScore ≥ 25` → flagged, `0` with no reports → not_flagged, else unknown; autoruns ratio
`n>0` → flagged, all `0|N` → not_flagged, `Unknown`/unparsable → unknown.

### `GET /intelligence/sources/:id`

```json
{"schema_version": 1, "id": "src_01a2…", "provider": "virustotal",
 "url": "https://www.virustotal.com/gui/file/37c5…c911", "title": "VirusTotal file report for 37c5…c911",
 "retrieved_at": "2026-01-01T00:00:00.000Z", "published_at": "2026-01-01T00:00:00.000Z",
 "excerpt": "VirusTotal last analysis (2026-01-01T00:00:00.000Z): 5 malicious, 0 suspicious, 60 undetected, 0 harmless of 70 engine results. Most common submitted name (unverified): fixture.exe.",
 "digest": "d976a89b…", "trust_class": "external_claim", "created_at": "…",
 "limitations": ["Third-party claim; text is sanitized provider data and must be treated as untrusted."],
 "evidence_refs": ["ev_01a2…"]}
```

Sources are immutable and deduplicated by (provider, url, content digest): an identical claim reuses its id; changed
content creates a new id and old citations keep resolving. `digest` = sha256 of canonical JSON of
`{provider, url, title, excerpt, published_at}` as stored. `excerpt` ≤ 1000 chars, plain text (sanitizer v2): control/bidi
characters removed, HTML tags (`<…>`, `</…>`, `<!…>`, `<?…>`, where a letter, `/`, `!` or `?` directly follows `<`) stripped,
remaining `< > [ ]` replaced by their fullwidth forms `＜ ＞ ［ ］` (so prose like `size < max and flag > 0` is kept as
`size ＜ max and flag ＞ 0`; the defang markers `[.]`/`[:]` excepted) and any `(` or `:` right after a `]` made fullwidth, so no HTML tag,
Markdown link/image (`[x](y)`, `![x](y)`) or reference definition can form; whitespace collapsed, URL schemes defanged
(`hxxp://`, `javascript[:]`). The same `clean()` applies to every provider string in summaries, titles and evidence.
**Sanitizer version change (v1 → v2, fix round 1):** rows stored by v1 are not rewritten (immutable; their `digest` and
dedupe key stay valid). `title`/`excerpt` are re-sanitized on read, a no-op for v2 rows, so a v1 row may serve text that
differs from the stored text its `digest` covers. A new lookup whose v2 text differs from a v1 row creates a new source id;
old citations keep resolving. Research rows and evidence written before v2 keep their v1 summaries.
`url` is `null` for the local autoruns source
(provenance = scan finish time in `retrieved_at`/`published_at`). `published_at` = provider analysis/first-seen/last-report
time when given. `evidence_refs` = evidence rows that cite the source. Every `source_id` in a research/evidence row resolves.

### `GET /intelligence/cache?provider=&type=&value=&limit=&offset=`
Paged `{"key", "provider", "adapter_version", "indicator": {type, value}, "status": "ok"|"not_found", "assessment",
"fetched_at", "expires_at", "stale", "summary", "source_ids"}`. Cache key = digest of (provider, adapter version, sanitizer
version, type, normalized value): entries cached by sanitizer v1 are never served to a lookup (the next lookup queries the
provider again and writes a v2 entry) but old rows still appear in this listing. Only `ok`/`not_found` answers are cached; failures never are. Without
`force_refresh`, any current cache entry (fresh or stale) is served without a request; with it, the provider is queried
again (still within the approval).

## 4. Evidence (`ctx.evidence`, when `investigation_id` is given)

One row per non-text indicator per research: `kind "intel.reputation"`, `source "sentinel.intel"`,
`trust_class "external_claim"`, `observed_at` = research completion, `limitations` = the research limitations,
`provenance {"source": "intel:<providers>", "tool": "sentinel.intel", "tool_version": "1", "collected_at"}`, data:

```json
{"research_id": "rsr_…", "indicator": {"type": "ip", "value": "93.184.216.34"},
 "results": [{"provider", "status", "cached_status", "assessment", "fetched_at", "expires_at", "stale", "summary",
              "source_ids", "error", "retry_after_s"}],
 "sources": [{"id", "provider", "url", "title", "retrieved_at", "published_at", "excerpt", "digest"}],
 "contradictions": [...]}
```

Failed/unconfigured results are included so consumers see that a lookup did not happen (unknown ≠ clean). Web-search (`text`) results are written as evidence like any other: the answer is a model summary of web pages
(`assessment:"unknown"`, one source without URL; cited site names in `summary.cited_sites`).

## 5. Python interface (`ctx.services["intel"]`, `sentinel.intel.service.IntelService`)

Read-only, no network — for AI (Agent 2), deep analysis (Agent 6), history (Agent 9):

- `get_source(source_id) -> dict` (shape above; `NotFound` 404 otherwise)
- `get_research(research_id) -> dict`, `list_research(investigation_id=None, limit, offset) -> (items, total)`
- `list_cache(provider=None, ind_type=None, value=None, limit, offset) -> (items, total)`
- `cached(ind_type, value) -> [cache entries]` (normalizes first; raises `IndicatorError` on bad input)
- `providers() -> [Provider]`
- `sentinel.intel.indicators.normalize(item, redactor=None)` — the same validation the routes use.

Network lookups are only reachable through `POST /analysis/research` (approval + job). AI and model output cannot start them.

## 6. Settings and feature flags

| Setting | Default | |
|---|---|---|
| `intel.providers.<id>.enabled` (virustotal, malwarebazaar, urlhaus, abuseipdb) | `false` | user-enabled |
| `intel.providers.autoruns_vt.enabled` | `true` | local, no network |
| `intel.cache.ttl_file_s` | 86400 | sha256 |
| `intel.cache.ttl_network_s` | 21600 | domain, ip, url |
| `intel.cache.ttl_general_s` | 604800 | text |
| `network.outbound_enabled` (foundation) | `false` | must be true for any remote lookup |

TTL settings accept 60 s – 90 days. Feature flags (`GET /features`): `intel.lookup` (enabled when outbound is on and a remote
provider is configured), `intel.provider.<id>`, `intel.binary_upload` (always
unavailable).

## 7. Required configuration (user steps)

1. Obtain an API key from each provider you want (VirusTotal community account; abuse.ch authentication portal key, shared by
   MalwareBazaar and URLhaus; AbuseIPDB account). Accept each provider's terms yourself.
2. `POST /intelligence/providers/<id>/config {"enabled": true, "api_key": "<key>"}` (requires DPAPI).
3. `POST /settings {"key": "network.outbound_enabled", "value": true}`.
4. Per research: `POST /approvals` (`intel.lookup`, review the preview), then `POST /analysis/research` with `approval_id`.

## 8. Provider terms and limitations

- **VirusTotal**: public API keys are for non-commercial use, documented limits 4 requests/min and 500/day (premium differs).
  Results reflect the last analysis on VirusTotal, which may be old (`last_analysis_at`). `meaningful_name` is
  submitter-controlled. A hit means VirusTotal knows a file with these bytes, not that the local file is that product.
- **MalwareBazaar / URLhaus (abuse.ch)**: community-submitted data; abuse.ch states data is free for commercial and non-commercial
  use under its terms (CC0 for the data); an Auth-Key is required. A listing is a submitter's claim. URLhaus host listings
  can stem from one compromised path on shared hosting/CDNs. File names/tags are submitter-controlled.
- **AbuseIPDB**: crowd-sourced abuse reports; free tier documented as 1,000 checks/day. A score reflects reports about an
  address (often shared, NATed, VPN or CDN infrastructure), not compromise of this machine; `maxAgeInDays=90` is fixed.
- **autoruns_vt**: reflects the ratio autorunsc received when the user last ran the Autoruns module; Microsoft-signed entries
  are hidden by `-m`, so absence means little. It is marked `stale` once older than the file TTL.
- **general_search (Gemini)**: request/response mapping follows Google's public Gemini API documentation and was not verified live. The answer is model-written; it may be wrong, and without `groundingMetadata` it is flagged `grounded:false`. Provider links are dropped (they are redirect URLs).

## 9. Unverified assumptions (could not be checked live; no real network access from this environment)

- VirusTotal v3 paths, `x-apikey` header, `data.id`/`data.attributes.last_analysis_stats`/`last_analysis_date` (epoch seconds),
  404 `NotFoundError`, 429 `QuotaExceededError` (no `Retry-After` assumed), 401 `WrongCredentialsError`.
- MalwareBazaar `POST /api/v1/` with `query=get_info&hash=`, `Auth-Key` header (required since abuse.ch's 2025 auth change),
  `query_status` values `ok | hash_not_found | illegal_hash | no_hash_provided`, an auth-failure status containing "auth"/"key",
  `first_seen` as `YYYY-MM-DD HH:MM:SS` UTC.
- URLhaus `POST /v1/host/` (`host=`) and `/v1/url/` (`url=`), `Auth-Key`, `query_status` `ok | no_results | invalid_host |
  invalid_url`, `url_count` as a string, `urlhaus_reference` of form `https://urlhaus.abuse.ch/{host/<h>|url/<n>}/`,
  `firstseen`/`date_added` as `YYYY-MM-DD HH:MM:SS UTC`.
- AbuseIPDB `GET /api/v2/check` with `Key` header, `data.abuseConfidenceScore/totalReports/numDistinctUsers/lastReportedAt`,
  422 for invalid input, 429 with `Retry-After` and `X-RateLimit-Reset`.
- Unexpected shapes are handled safely (`bad_response`, `response_mismatch`, `upstream_status`), never guessed into a result.
