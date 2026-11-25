# Agent 1 handoff — Backend architecture and infrastructure (Wave 0)

Branch `agent/01-foundation`, worktree `C:/Users/user/sentinel-wt/a01`, based on `35cb87b`.
Frozen interface for downstream agents: `docs/api/foundation.md`.

## Scope completed

- **Legacy-compat suite** (`tests/legacy/`, 38 tests) pins `assess_proc`, `assess_conn`, `flag_text` (IFEO, Winlogon,
  Defender, staging path, encoded command, WMI, threat history; tie-breaking; truncation), a sha256 digest of the whole
  `RULES` table, `judge_vt`, `staging_grade`, `csv_table`, `hollows_table` (synthetic `scan_report.json`), exclusion
  matching (`excl_for_proc/conn/finding`, `_host_match`, `apply_excl`, `load_exclusions`), `module_detail`/`module_summary`
  with finding exclusions, and the legacy HTTP surface (token 403s, bad Host 403, `/api/live`, `/api/modules`,
  exclusions add/dedupe/delete round trip incl. the file on disk) against an in-process `server.Server` on an ephemeral
  port with `RESULTS`/`EXCL_FILE` in a temp dir. Verified green on the baseline `server.py` (commit `fa5bfc5` and again with
  the pre-hook `server.py` from `b661ad0`) and after the hook commit `993f77a`.
- **Foundation package** `sentinel/foundation/` (stdlib only): SQLite with per-thread connections, WAL, busy timeout,
  `BEGIN IMMEDIATE` transactions, migration runner with SQLite-backup-API pre-migration backups; JSON-schema-subset validator;
  router + `Api` (Host / Origin / Sec-Fetch-Site / token-in-URL / constant-time auth / Content-Type / size cap / schema /
  request IDs / error envelope / pagination / 202 jobs / SSE writer); repositories for investigations, artifacts,
  observations, evidence (immutable via triggers, `supersedes`), analyses, jobs + job_events, approvals, audit (append-only
  via triggers), settings (monotonic revision), credentials; `JobManager` (light/heavy pools, bounded queues, stages,
  nullable progress, cooperative cancel, hard deadline, partial results, result refs, sequenced events, restart
  reconciliation to `interrupted`, never resumes); `ActionPolicy` with the 15 ledger actions (`intel.binary_upload` locked)
  and `ApprovalService` (route-only issue with `confirm: true`, binding digest over action/target digest/config
  revision/scope/destination/budget/session, ≤ 900 s expiry, atomic single-use consume with typed rejection reasons);
  redacting audit log; artifact registration (streamed SHA-256, format sniff, file id, strict path policy,
  `revalidate`, `read_verified`, no binary copies); DPAPI credential store; deterministic redactor; safe outbound client
  per D5 with injectable resolver/transport; feature-flag registry; `LegacyBridge` protocol + `ServerLegacyBridge` +
  `UnavailableLegacyBridge`.
- **Routes** (`sentinel/foundation/routes.py`): `/health`, `/features`, `/settings` (GET/POST), `/investigations`
  (GET/POST), `/investigations/:id` (GET/POST), `/investigations/:id/evidence`, `/jobs`, `/jobs/:id`, `/jobs/:id/events`
  (SSE + polling), `/jobs/:id/cancel`, `/approvals` (GET/POST), `/approvals/:id`, `/audit`, `/artifacts` (GET/POST),
  `/artifacts/:id`, `/artifacts/:id/revalidate`.
- **Composition root draft** `sentinel/app.py`: `build_app(config, packages)` implementing LEDGER §4 with range checks,
  ordered migrations and per-package failure isolation. `sentinel/__init__.py` (version string).
- **server.py hook** (separate commit, additive, 34 lines): `start_v1()`, `v1_dispatch()`, two dispatch lines, one startup call.
- **Shared test support** `tests/support/`: `AppEnv`, `TestClient`, `FakeLegacyBridge`, `FakeResolver`, `FakeTransport`,
  `ManualClock`, `fake_process`, `fake_connection`, `LegacyServer`, `raw_request`.
- **Docs**: `docs/api/foundation.md` (frozen contract), this handoff.

## Files

New: `sentinel/__init__.py`, `sentinel/app.py`, `sentinel/foundation/{__init__,approvals,artifacts,audit,context,credentials,db,
errors,evidence,flags,http,investigations,jobs,legacy,migrations,outbound,policy,redaction,routes,schema,settings,util}.py`,
`tests/__init__.py`, `tests/support/{__init__,app,fakes,http,legacy_server}.py`, `tests/legacy/{__init__,test_rules,
test_exclusions,test_http}.py`, `tests/foundation/{__init__,test_schema_db,test_http_security,test_investigations,test_jobs,
test_approvals,test_artifacts,test_outbound,test_redaction_credentials,test_app_composition,test_legacy_integration,
test_server_hook}.py`, `docs/api/foundation.md`, `docs/handoffs/AGENT_01_FOUNDATION.md`.
Modified: `server.py` (hook commit only).

## Public interfaces and migrations

See `docs/api/foundation.md` for signatures. Migration **1 `foundation_core`** (range 1–99) creates `settings`,
`settings_revision`, `credentials`, `artifacts`, `observations`, `investigations`, `evidence`, `analyses`, `jobs`,
`job_events`, `approvals`, `audit` (+ indexes and immutability triggers); `schema_migrations` is created by the runner.
`ctx` attribute names are exactly those of LEDGER §4 plus `observations`, `session_digest`, `started_at`, `packages`.
Setting `network.outbound_enabled` (boolean, **default false**). Job states exactly as in the shared contract.
Approval binder signature: `binder(ctx, target: dict, params: dict) -> policy.Binding`, registered with
`ctx.policy.register_binder(action, binder, params_schema=None, ttl_s=None)`.

## Tests run and results

From the worktree root:
- `python -m unittest discover -s tests -t . -v` → **Ran 124 tests, OK** (0 failures, 0 errors, 0 skipped; ~16 s).
- `python -m unittest discover -s tests/legacy -t .` → **Ran 38 tests, OK** with the pre-hook `server.py` (checked out from
  `b661ad0`) and **Ran 38 tests, OK** with the hooked `server.py` (`993f77a`); first verified on baseline at `fa5bfc5`.
- `python -m py_compile` over `server.py`, `sentinel/**/*.py`, `tests/**/*.py` → OK; `python -c "import server"` → OK.

Acceptance coverage (all fixtures/mocks, loopback only): auth failure, bad Host, cross-origin `Origin`, `Sec-Fetch-Site:
cross-site`, token-in-URL, oversize/non-JSON/NaN/non-object/invalid/wrong-content-type bodies; duplicate/replayed/expired/
stale/wrong-scope/wrong-action/wrong-session/disabled-action approvals with the approval left unconsumed, plus a 16-thread
concurrent consume with exactly one winner; jobs complete, cancel (queued and running), time out (cooperative and
non-cooperative, partial recorded, late result discarded), queue-full rejection without side effects, restart
reconciliation to `interrupted` with no resume; 12-thread concurrent writes (evidence, settings revision, investigation
revision, audit) with exact counts and `integrity_check = ok`; artifact byte change invalidates `read_verified`,
`revalidate`, investigations and approvals bound to the old digest; replaced file with identical bytes detected; path
rejections (UNC, device, `\??\`, reserved names, ADS, directory, relative, `..`, trailing dot/space, symlink, out-of-scope);
outbound rejects disabled, non-HTTPS, loopback/private/link-local/CGNAT/mapped/6to4/NAT64, DNS rebinding (pinned IP),
redirect-to-private, redirect-to-http, redirect cap, oversize, timeout, credentials in URL, unregistered local endpoint,
strips credentials on cross-host redirect, audits without query strings or secrets; legacy `/api/live` worst latency
< 1 s over 10 requests while 3 CPU-bound jobs run (1 heavy running, 2 heavy queued, 2 light); an idle app (built with
DPAPI, 2.5 s, no requests) makes zero socket/connect/getaddrinfo/create_connection/gethostbyaddr calls; SSE authenticates
via header, rejects token-in-URL, heartbeats, resumes with `Last-Event-ID`, ends on terminal state and enforces the stream
cap; DPAPI round trip with no plaintext in the DB file or audit; v1 hook routing, typed 503 on unavailable/failed build,
legacy endpoints unchanged with v1 attached.

## Integration steps for the lead

1. Merge `agent/01-foundation` (commits listed below). Review the hook commit `993f77a` separately; it only adds
   `V1`, `start_v1()`, `v1_dispatch()`, the two `if v1_dispatch(self): return` lines and the `start_v1()` call after
   `load_exclusions()`.
2. Take ownership of `sentinel/app.py`: append feature packages to `DEFAULT_PACKAGES` in merge order (e.g.
   `"sentinel.staticanalysis", "sentinel.intel", "sentinel.ai", "sentinel.rules"`). `PACKAGE_RANGES` mirrors LEDGER §3.
3. Publish `docs/api/foundation.md` and the integration commit to Wave 1 agents. Their tests use
   `tests.support.AppEnv(packages=[their_pkg])`.
4. First production start creates `results/sentinel.db` (+ `-wal`/`-shm`) or `$SENTINEL_DATA_DIR/sentinel.db`; all are
   git-ignored (`results/`, `*.db`, `*.db-wal`, `*.db-shm`). Pre-migration backups go to `<data_dir>/backups/`.
5. UI (Agent 8): call `/api/v1` with the existing `X-Token` header; use fetch streaming for SSE (EventSource cannot send
   headers); enable outbound via `POST /api/v1/settings {"key": "network.outbound_enabled", "value": true}` only on explicit
   user action.

## Unresolved questions / decisions for the lead

- `network.outbound_enabled` defaults to **false** (safe default, D5 "gates everything"). AI cloud and intel lookups need the
  user to turn it on; the lead may prefer a different UX (e.g. enabling it as part of the first provider setup).
- `/settings` routes and `GET /approvals/:id`, `GET /artifacts` are additions beyond the work-order route list (needed for the
  outbound toggle and UI); no existing names changed.
- No credential HTTP routes: secrets enter only through feature endpoints (e.g. Agent 2's `POST /providers` with `api_key`)
  calling `ctx.credentials.set`. Confirm that is the intended shape.
- `awaiting_approval` exists as a state (reconciled on restart, cancellable) but no foundation API creates it; features that
  want "queued pending approval" should consume the approval before `submit` instead.
- Finding targets match `module_detail` output, which drops excluded text-module flags; excluded **text** findings therefore
  cannot be investigated (excluded **table** rows can). Changing that requires a bridge method returning raw `RES` (lead).
- Error codes added beyond LEDGER §5's list: `invalid_json`, `token_in_url`, `method_not_allowed`, `length_required`,
  `bad_request`, `queue_full`, `outbound_blocked`, `upstream_error`, `upstream_timeout` (the ledger says "codes incl.").

## Security implications

- v1 enforces Host, Origin, Sec-Fetch-Site, header-only auth (no tokens in URLs, incl. SSE), JSON-only bodies with caps;
  legacy endpoints are untouched (they still lack Origin checks — unchanged by design).
- Approvals are route-issued only, single-use, short-lived, session-bound, and re-bound to current state at consume time.
- No network use at build time or idle (verified by test); outbound only through `OutboundClient`, off by default,
  SSRF-hardened, audited without secrets or query strings. `system_resolver`/`SocketTransport` are the only real-network
  code and are never exercised by tests.
- Secrets: DPAPI current-user ciphertext only; never returned or logged; redaction applied to all audit details and job
  error messages.
- Artifacts: hashing reads files but never executes or copies them; device/UNC/ADS/link paths refused; identity re-verified
  before use. Job failure messages are redacted but may include exception text from local code.
- Evidence and audit rows cannot be updated or deleted (SQLite triggers), which also means there is no retention/purge yet.

## Features not implemented / limitations

- No retention or purge for audit, evidence or job events; DB grows until a future history/retention feature.
- Job timeouts cannot kill a Python thread: a non-cooperative job is marked terminal at its deadline but its thread keeps
  its worker slot until it returns (visible honestly in `stats()`); long-running tools must run as subprocesses with their
  own kill (feature agents' responsibility).
- `signature` on artifacts is always `null` (Agent 4 supplies signature observations).
- DPAPI availability is self-tested at startup; on non-Windows or failure the credential feature reports unavailable.
- SSE streams hold one HTTP thread each (bounded by `sse_max_streams`, default 4, lifetime 600 s).
