# Sentinel v1 foundation — frozen contract (Agent 1)

Everything a feature package needs from the foundation: import paths, signatures, `ctx` attributes, tables,
routes, error codes, job states, approval binders, package registration and test fixtures. Python 3.10 stdlib
only. Package layout and ownership: `docs/integration/LEDGER.md` §2. If this document and the code disagree,
the code wins and this document is a bug.

## 1. Import map

| Import | What |
|---|---|
| `sentinel.app` | `build_app`, `default_config`, `App`, `DEFAULT_PACKAGES`, `PACKAGE_RANGES` (lead-owned) |
| `sentinel.foundation.context` | `AppConfig`, `AppContext` |
| `sentinel.foundation.errors` | `ApiError`, `ValidationFailed`, `NotFound`, `Conflict`, `FeatureUnavailable`, `ApprovalInvalid`, `ArtifactChanged`, `OutboundBlocked`, `QueueFull`, `STATUS` |
| `sentinel.foundation.http` | `Router`, `Request`, `Response`, `SSEResponse`, `SSEStream`, `StreamClosed`, `page_params`, `paged`, `accepted`, `MAX_BODY` |
| `sentinel.foundation.schema` | `validate`, `ensure`, `check_schema` |
| `sentinel.foundation.db` | `Database`, `MigrationError` |
| `sentinel.foundation.jobs` | `JobType`, `JobContext`, `JobManager`, `JobCancelled`, `JobTimeout`, `JobBlocked`, `STATES`, `TERMINAL` |
| `sentinel.foundation.policy` | `ActionPolicy`, `ActionSpec`, `Binding`, `DEFAULT_ACTIONS` |
| `sentinel.foundation.approvals` | `ApprovalService` |
| `sentinel.foundation.evidence` | `EvidenceRepo`, `ObservationRepo`, `AnalysisRepo`, `process_identity`, `TRUST_CLASSES` |
| `sentinel.foundation.investigations` | `InvestigationService`, `STATUSES` |
| `sentinel.foundation.artifacts` | `ArtifactService`, `check_path`, `sniff` |
| `sentinel.foundation.outbound` | `OutboundClient`, `PinnedRequest`, `OutboundResponse`, `ResponseTooLarge`, `address_problem`, `SETTING` |
| `sentinel.foundation.credentials` | `CredentialStore`, `DPAPIProtector`, `default_protector` |
| `sentinel.foundation.redaction` | `Redactor` |
| `sentinel.foundation.audit` | `AuditLog`, `CATEGORIES` |
| `sentinel.foundation.settings` | `SettingsStore` |
| `sentinel.foundation.flags` | `FeatureRegistry` |
| `sentinel.foundation.legacy` | `LegacyBridge` (Protocol), `ServerLegacyBridge`, `UnavailableLegacyBridge` |
| `sentinel.foundation.util` | `Clock`, `iso`, `parse_iso`, `new_id`, `canonical_json`, `digest`, `SCHEMA_VERSION` |
| `tests.support` | `AppEnv`, `TestClient`, `FakeLegacyBridge`, `FakeResolver`, `FakeTransport`, `ManualClock`, `fake_process`, `fake_connection` |
| `tests.support.legacy_server` | `LegacyServer` (real server.py on a temp results dir) |

## 2. Package contract (how a feature package plugs in)

`sentinel/<pkg>/__init__.py` exposes (all optional except what you use):

```python
MIGRATIONS = [(version: int, name: str, sql: str), ...]   # re-export from .migrations; version in your LEDGER §3 range
def init(ctx) -> None                     # build services; store them in ctx.services["<pkg>"]; local DB only, no network
def register(router, ctx) -> None         # add /api/v1 routes (router auto-tags them with your package as owner)
def features(ctx) -> dict                 # {"<pkg>.<flag>": {"available": bool, "enabled": bool, "reason": str}}
```

`sentinel.app.build_app(config, packages=None, *, legacy=None, clock=None, resolver=None, transport=None, protector="default") -> App`

1. Imports packages (module objects or dotted names; `None` -> `DEFAULT_PACKAGES`, currently empty — the lead appends).
2. Rejects a package whose migration versions fall outside its `PACKAGE_RANGES` entry or collide with another's.
3. Applies foundation migrations, then each package's, in ascending version order, each migration in its own transaction.
4. Builds the foundation services into `AppContext`, runs `jobs.reconcile()` (interrupted jobs), registers foundation routes.
5. For each package: `init(ctx)`, `register(scoped_router, ctx)`, `features(ctx)` is added to the registry.
6. Failure isolation: a package that fails to import / migrate / init / register is disabled — its routes are removed
   (`router.remove_owner`), `ctx.services["<pkg>"]` is dropped, `GET /health` lists `{"name", "ok": false, "error"}` and
   `GET /features` reports `"<pkg>.package": {"available": false, ...}`. A foundation failure raises; server.py then
   answers `/api/v1/*` with 503 `v1_unavailable`. Legacy endpoints never depend on v1.
7. Starts job workers (unless `config.start_jobs=False`).

`App.handle(handler) -> bool` (True for every `/api/v1` path, never raises), `App.close(timeout=5.0)`.

Rules for packages: foreign keys may reference foundation tables only; never ALTER/UPDATE foundation tables
directly — use the services below; register job types / binders / settings / local endpoints in `init` or `register`.

## 3. `AppConfig` and `ctx` (`AppContext`)

`AppConfig(data_dir, port, token, dev_origin=None, light_workers=4, heavy_workers=1, light_queue=32, heavy_queue=4,
artifact_max_bytes=512 MiB, artifact_roots=None, sse_max_streams=4, sse_max_lifetime_s=600.0, sse_heartbeat_s=15.0, start_jobs=True)`.
`default_config(*, port, token, results_dir=None, **overrides)`: `data_dir` = `$SENTINEL_DATA_DIR` or `results_dir` or `<repo>/results`;
`dev_origin` = `$SENTINEL_DEV_ORIGIN`.

| `ctx.` attribute | Type | Notes |
|---|---|---|
| `config` | `AppConfig` | |
| `clock` | `Clock` | `.now()` -> aware UTC datetime |
| `db` | `Database` | `<data_dir>/sentinel.db` |
| `redactor` | `Redactor` | identities from the current Windows session |
| `audit` | `AuditLog` | |
| `settings` | `SettingsStore` | global `revision()` |
| `policy` | `ActionPolicy` | |
| `approvals` | `ApprovalService` | |
| `jobs` | `JobManager` | |
| `artifacts` | `ArtifactService` | |
| `evidence` | `EvidenceRepo` | |
| `observations` | `ObservationRepo` | |
| `investigations` | `InvestigationService` | |
| `analyses` | `AnalysisRepo` | |
| `outbound` | `OutboundClient` | the only sanctioned network path |
| `credentials` | `CredentialStore` | DPAPI |
| `features` | `FeatureRegistry` | |
| `legacy` | `LegacyBridge` | `UnavailableLegacyBridge` when not attached |
| `session_digest` | `str` | sha256 of this run's token |
| `started_at` | `str` | UTC ISO |
| `services` | `dict` | `"<pkg>" -> your services` |
| `packages` | `list` | `[{"name", "ok", "error"}]` |

## 4. Storage

`Database(path)` / `Database.in_dir(data_dir)`: one connection per thread (autocommit, `row_factory=Row`, WAL,
`foreign_keys=ON`, `busy_timeout=10000`, `synchronous=NORMAL`).

- `db.transaction()` — context manager, `BEGIN IMMEDIATE`, nested calls join the outer transaction; yields the connection.
- `db.execute(sql, params)`, `db.query(...) -> [dict]`, `db.query_one(...) -> dict|None`, `db.scalar(...)`.
- `db.close_thread()` — the HTTP layer calls it after every request and job workers after every job. Call it at the end of
  any thread you start yourself.
- `db.close_all(timeout=2.0)` — shutdown (`App.close()`): closes idle connections at once; a connection in use (mid-statement or
  inside `transaction()`) is never closed under its thread — the owner closes it when its statement/transaction ends (waits up
  to `timeout`). A thread that touches the DB afterwards transparently gets a new connection, so stop your threads first.
- `db.retry_locked(fn, *args, budget_s=30, stop=None, **kw)` — runs a whole unit of work (e.g. a function wrapping one
  `transaction()`) and retries it with backoff (50 ms .. 1 s) while SQLite reports `database is locked`/busy, until `budget_s`
  or the `stop` event; never retries inside an open transaction. `sentinel.foundation.db.is_lock_error(exc)` tests for that error.
  A lock error that escapes a route becomes 503 `db_busy` with `Retry-After: 1` (nothing was changed; retry).
- `db.migrate(migrations, *, on_error=None, backup_dir=None, backup=True, keep_backups=3) -> [applied versions]`;
  `db.backup_before_upgrade(migration_sets, *, backup_dir=None, keep=3) -> path|None`; `db.schema_version()`; `db.backup(dest)`.
- Backup/migration guidance: `build_app` writes **one** pre-upgrade copy per startup, before the first migration, and only when the
  database already has applied versions and some package has pending ones (none on a fresh install, none when nothing is pending),
  with the SQLite backup API to `<data_dir>/backups/sentinel-<UTC stamp>-v<old version>.db`; older copies are pruned so that the new
  copy plus the newest 2 others remain (the copy just written is never pruned, even if older files carry later stamps).
  To roll back, stop Sentinel and copy the backup over `sentinel.db` (delete `sentinel.db-wal`/`-shm`). An applied version may never
  be renamed or edited — add a new version.

Foundation tables (migration 1 `foundation_core`): `schema_migrations`, `settings`, `settings_revision`, `credentials`,
`artifacts`, `observations`, `investigations`, `evidence` (UPDATE/DELETE forbidden by trigger), `analyses`, `jobs`,
`job_events`, `approvals`, `audit` (UPDATE/DELETE forbidden by trigger). Indexes on created_at, target, status, kind,
digest, sha256 as used by the list methods. All timestamps are fixed-width UTC strings `YYYY-MM-DDTHH:MM:SS.mmmZ`
(`util.iso`), lexicographically sortable. IDs: `util.new_id(prefix)` -> `<prefix>_<12 hex ms><16 hex random>`
(prefixes `inv ev obs an job apv art aud cred`; packages pick their own, e.g. `src`, `prop`).

## 5. HTTP layer

### Checks (in this order, for every `/api/v1` request)
1. `Host` must equal `127.0.0.1:<port>` or `localhost:<port>` -> else 403 `bad_host`.
2. `Origin`, if present, must be `http://127.0.0.1:<port>`, `http://localhost:<port>` or `SENTINEL_DEV_ORIGIN`; `Sec-Fetch-Site: cross-site` is rejected unless Origin is the dev origin -> 403 `forbidden_origin`.
3. Any of `token, access_token, x-token, x_token, authorization, bearer, auth_token` in the query string, or the token value anywhere in the URL (raw, percent-encoded or `+`-encoded, up to three decoding rounds) -> 401 `token_in_url`.
4. `X-Token: <token>` or `Authorization: Bearer <token>` (constant-time compare) -> else 401 `unauthorized` (also for unknown routes).
5. Route match (most literal segments wins; path params `[A-Za-z0-9_.:-]{1,160}`) -> 404 `not_found` / 405 `method_not_allowed`.
6. POST body: `Content-Type: application/json` (415 `unsupported_media_type`), `Content-Length` required, no chunked (411 `length_required`), `<= route.max_body` (default 64 KiB; 413 `payload_too_large`), valid JSON without NaN/Infinity and not absurdly deeply nested (400 `invalid_json`), a JSON object (422), route schema (422 `validation_failed`). An empty body is `{}`.

Every response carries `X-Request-Id: req_<16 hex>`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`.

### Registering routes

```python
from sentinel.foundation.http import Response, accepted, page_params, paged

def register(router, ctx):
    def get_thing(req):                 # req: Request
        return {"id": req.params["id"]}  # dict -> 200 JSON
    def list_things(req):
        limit, offset = page_params(req)            # ?limit (1-200, default 50) &offset
        items, total = ctx.services["mypkg"].list(limit=limit, offset=offset)
        return paged(items, limit, offset, total)   # {"items": [...], "page": {"limit", "offset", "total"}}
    def start(req):
        job, estimate = ctx.jobs.submit("mypkg.work", req.body, request_id=req.request_id)
        return accepted(job, estimate)              # 202 {"job": Job, "estimate": {...}|null}
    router.get("/things/:id", get_thing, name="mypkg.things.get")
    router.get("/things", list_things, name="mypkg.things.list")
    router.post("/things", start, name="mypkg.things.start", schema=THING_SCHEMA, max_body=64 * 1024)
```

`Router.add(method, path, handler, *, name, schema=None, max_body=MAX_BODY, owner="foundation")` (`get`/`post` shortcuts).
Methods GET/POST only; `path` is relative to `/api/v1`; `name` unique; same method + same shape conflicts raise `ValueError`.
Handlers return `dict` (200), `Response(status, body, headers)`, or `SSEResponse(producer)` where `producer(stream: SSEStream)`
calls `stream.send(data, event=, id=)`, `stream.heartbeat()`, checks `stream.expired` / `stream.heartbeat_due()`.
Raise `ApiError` subclasses for failures; any other exception becomes 500 `internal` (logged, message not leaked).

`Request` fields: `method, path, params, query (dict -> [values]), headers, body (dict|None), request_id, route_name, ctx, handler`;
`req.arg(name, default)`, `req.wants_sse()`.

### Error envelope and codes

```json
{"error": {"code": "validation_failed", "message": "request body failed validation", "request_id": "req_6a1f...",
           "details": {"errors": [{"path": "$.target.type", "code": "enum", "message": "value is not one of the allowed values"}]}}}
```

| code | status | | code | status |
|---|---|---|---|---|
| `bad_request` | 400 | | `conflict` | 409 |
| `invalid_json` | 400 | | `artifact_changed` | 409 |
| `unauthorized` | 401 | | `length_required` | 411 |
| `token_in_url` | 401 | | `payload_too_large` | 413 |
| `budget_exceeded` | 402 | | `unsupported_media_type` | 415 |
| `forbidden_origin` | 403 | | `validation_failed` | 422 |
| `bad_host` | 403 | | `rate_limited` | 429 |
| `approval_required` | 403 | | `queue_full` | 429 |
| `approval_invalid` | 403 | | `internal` | 500 |
| `outbound_blocked` | 403 | | `upstream_error` | 502 |
| `not_found` | 404 | | `feature_unavailable` | 503 |
| `method_not_allowed` | 405 | | `db_busy` | 503 (`Retry-After: 1`) |
| | | | `v1_unavailable` | 503 |
| | | | `upstream_timeout` | 504 |

`ApiError(code, message, *, status=None, details=None)`; `ApiError.to_dict()` is the shape stored in `job.error`.

### Schema validator

`validate(value, schema) -> [{"path", "code", "message"}]`, `ensure(value, schema, message)` raises `ValidationFailed`.
Keywords: `type` (string or list; `integer` excludes bool), `enum`, `const`, `required`, `properties`,
`additionalProperties` (bool or schema; default true), `minLength/maxLength`, `pattern` (`re.search`), `minimum/maximum`,
`items`, `minItems/maxItems`, `anyOf`. `check_schema` rejects `$ref, allOf, oneOf, not, if/then/else, format, ...`.
Depth capped at 64, errors at 50. Use it for model output too.

## 6. Routes (foundation)

All under `/api/v1`. Lists accept `?limit=&offset=` and return `{"items": [...], "page": {...}}`.

| Method & path | Body | Response |
|---|---|---|
| `GET /health` | | `{schema_version, status:"ok", started_at, db:{schema_version}, jobs:{light:{workers,queued,queue_capacity,running}, heavy:{...}}, legacy:{attached}, packages:[{name, ok, error}]}` |
| `GET /features` | | `{schema_version, features:{name:{available, enabled, reason, owner}}, actions:[{name, owner, requires_approval, enabled, locked, reason, has_binder, ttl_s}]}` |
| `GET /settings` | | `{revision, items:[{key, value, default, description, owner, revision, updated_at}]}` |
| `POST /settings` | `{key, value, expected_revision?}` | `{revision, item}`; 404 unknown key, 409 stale revision |
| `GET /investigations?status=&target_type=` | | list of Investigation (without `snapshot`) |
| `POST /investigations` | `{target, notes?}` | 201 Investigation (with `snapshot`) |
| `GET /investigations/:id` | | Investigation with `snapshot` |
| `POST /investigations/:id` | `{status?, notes?, expected_revision?}` | Investigation; 409 on revision mismatch |
| `GET /investigations/:id/evidence?kind=` | | list of Evidence |
| `GET /jobs?state=&type=&investigation_id=` | | list of Job (without `result`/`partial`) |
| `GET /jobs/:id` | | Job |
| `GET /jobs/:id/events?after=` | | JSON polling, or SSE with `Accept: text/event-stream` (see §7) |
| `POST /jobs/:id/cancel` | `{}` | Job; 409 if already terminal |
| `GET /approvals` | | list of this session's approvals |
| `POST /approvals` | `{action, target:{}, params:{}, confirm:true}` | 201 `{approval}` |
| `GET /approvals/:id` | | Approval of this session (another session's approval -> 404 `not_found`) |
| `GET /audit?category=&action=` | | list of audit events, newest first |
| `POST /artifacts` | `{path}` | 201 Artifact (existing identical registration is returned) |
| `GET /artifacts?sha256=` | | list of Artifact |
| `GET /artifacts/:id` | | Artifact |
| `POST /artifacts/:id/revalidate` | `{}` | Artifact, or 409 `artifact_changed` |
| `POST /artifacts/upload?name=` | raw bytes, `Content-Type: application/octet-stream` (max 256 MiB, `Content-Length` required, no chunking) | 201 Artifact. The bytes are streamed to `<data_dir>/uploads/<sha256[:16]>/<sanitized name>` and registered; the same bytes and name return the same artifact. Exists because browsers cannot reveal a dropped file's real path. 415 for a non-octet-stream type, 400 for an empty body, 413 over the cap. Router option `raw=True` skips JSON parsing; the handler calls `Request.stream_body(fp)`. |

Investigation targets: `{"type":"process","pid":4242,"start"?:"<creation time>"}`,
`{"type":"connection","pid":4242,"proto"?,"la"?,"lp"?,"ra"?,"rp"?}`, `{"type":"finding","module":"persistence","key":"<flag text or table row key>"}`,
`{"type":"artifact","artifact_id":"art_..."}`. A `finding` key may also be **any line of a text module's output** (compared after
stripping whitespace); the snapshot then carries `record.line = {line, section, before[], after[]}` (3 lines of context each side),
`rule_severity.level -1` and a limitation saying the line is not graded. 404 if the target is not in the current live snapshot / last module result;
503 `feature_unavailable` if no legacy monitor is attached; 409 `artifact_changed` for a changed artifact.

Investigation example (`POST /investigations {"target":{"type":"process","pid":4242}}`):

```json
{"schema_version": 1, "id": "inv_01a214e9bf776a98857f27316abc",
 "target": {"type": "process", "id": "proc:4242:2026-01-01T00:00:00.0000000+00:00", "label": "sample.exe (PID 4242)"},
 "status": "open", "notes": "", "revision": 1, "snapshot_evidence_id": "ev_01a214e9bf780b3f1720f337e102",
 "rule_severity": {"level": 1, "severity": "low", "flags": [["low", "Unsigned binary"]], "excluded": null,
                   "excluded_flags": [], "source": "legacy deterministic rules"},
 "created_at": "2026-01-01T00:00:00.000Z", "updated_at": "2026-01-01T00:00:00.000Z",
 "limitations": ["rule_severity comes only from deterministic rules; AI verdicts are separate analyses."],
 "evidence_refs": ["ev_01a214e9bf780b3f1720f337e102"],
 "snapshot": {"schema_version": 1, "id": "ev_01a214e9bf780b3f1720f337e102", "investigation_id": "inv_01a2...",
   "kind": "observation.process", "source": "sentinel.live", "trust_class": "machine_observation",
   "observed_at": "2026-01-01T00:00:00.000Z",
   "data": {"target": {"type": "process", "id": "proc:4242:...", "request": {"type": "process", "pid": 4242}},
            "record": {"pid": 4242, "ppid": 1, "name": "sample.exe", "path": "C:\\Fixtures\\sample.exe", "cmd": "...", "start": "...",
                       "sig": {"status": "NotSigned", "signer": ""}, "flags": [["low", "Unsigned binary"]], "level": 1, "...": "..."},
            "collected_at": "2026-01-01T00:00:00.000Z", "snapshot_at": "2026-01-01T00:00:00.000Z", "missing_fields": [],
            "process_identity": "proc:4242:2026-01-01T00:00:00.0000000+00:00",
            "rule": {"level": 1, "severity": "low", "flags": [["low", "Unsigned binary"]], "excluded": null, "excluded_flags": []}},
   "limitations": ["Point-in-time snapshot of the live monitor; ...", "Command line, window title and path are controlled by the process and are untrusted data."],
   "provenance": {"source": "sentinel.live", "tool": "sentinel.legacy", "tool_version": "1", "collected_at": "2026-01-01T00:00:00.000Z"},
   "digest": "e12a9da2...", "supersedes": null, "superseded_by": null, "created_at": "2026-01-01T00:00:00.000Z"}}
```

`collected_at` is the legacy collection time (`LIVE.ts` / module `finished`), not the request time; when the source has none,
`missing_fields` contains `"collected_at"` and `observed_at` falls back to the snapshot time with a limitation saying so.
Excluded items keep their original flags in `rule_severity.excluded_flags` (baseline severity is never erased).

Artifact example: `{"schema_version":1, "id":"art_…", "sha256":"…", "size":123, "format":"pe|elf|script|archive|unknown",
"display_name":"tool.exe", "path":"C:\\…\\tool.exe", "status":"valid|changed|missing", "registered_identity":{"sha256","size","file_id","mtime_ns"},
"signature":null, "registered_at", "last_verified_at", "limitations":[…], "provenance":{…}}`.

## 7. Jobs

States (exact): `queued, preflight, awaiting_approval, running, cancel_requested, cancelled, partial, completed, failed,
interrupted, blocked`. Terminal: `cancelled, partial, completed, failed, interrupted, blocked`.

```python
from sentinel.foundation.jobs import JobType, JobBlocked

def run(job):                        # job: JobContext
    job.stage("parse", progress=None)       # progress: None (unknown) or a *measured* fraction 0..1
    for i, item in enumerate(items):
        job.check()                          # raises JobCancelled / JobTimeout: call often
        job.progress((i + 1) / len(items))
    job.partial({"done": n})                 # survives cancel/timeout/failure (job.partial)
    an = job.app.analyses.create(kind="static.summary", tool="mytool", ...)
    job.add_result_ref("analysis", an["id"])
    if some_failed: job.mark_partial("2 of 5 providers failed")   # ends as 'partial'
    return {"summary": ...}                  # job.result
ctx.jobs.register(JobType("static.basic", run=run, pool="heavy", timeout_s=600,
                          params_schema={...}, preflight=None, estimate=lambda params: {"seconds": None}))
```

`JobType(name, run, pool="light"|"heavy", timeout_s=300, params_schema=None, preflight=None, estimate=None, description="")`.
`JobContext`: `job_id, type, params, app (ctx)`, `cancelled`, `timed_out`, `check()`, `stage(name, progress=None, message=None)`,
`progress(value, message=None)`, `log(message, **data)`, `partial(data)`, `mark_partial(reason)`, `add_result_ref(kind, id)`.

`JobManager`: `register(job_type)`, `submit(type, params=None, *, investigation_id=None, timeout_s=None, actor, request_id) -> (job, estimate)`
(429 `queue_full` when the pool queue is full; nothing is created), `get(id)`, `list(...)`, `events(id, after=0, limit=200)`,
`wait_events(id, after, timeout)`, `wait(id, timeout)`, `cancel(id)`, `stats()`, `reconcile()`, `start()`, `shutdown()`.

Outcomes: return -> `completed` (or `partial` after `mark_partial`); `JobCancelled` -> `cancelled`; timeout -> the manager ends
the job at the deadline as `partial` (if partial data exists) or `failed`, `error.code="timeout"`, even if the function ignores
`check()` — a late return is discarded (`late_result_discarded` event); `JobBlocked(code, message)` or an `ApiError` whose code is
one of `feature_unavailable, approval_required, approval_invalid, budget_exceeded, outbound_blocked, artifact_changed` -> `blocked`;
other exceptions -> `failed` with `{"code":"internal","message":<redacted type: message>}`. Every stored `job.error` (message and
details) and `job.log` message passes through the redactor (Bearer tokens, keys, identities), capped at 500 characters. Cancel:
`queued`/`awaiting_approval` -> `cancelled` at once; `preflight`/`running` -> `cancel_requested`, then cooperative. State
changes, progress, partials and the terminal state retry while the database is locked (`db.retry_locked`); if the terminal state
still cannot be written, a reaper timer keeps retrying every 2 s until it lands, so a job never stays `running` because of a lock.
Startup reconciliation turns every non-terminal job into `interrupted` (`error.code="interrupted"`); nothing is ever resumed or
re-queued.

Job events: `{"seq": n, "at", "type": "state"|"stage"|"progress"|"log"|"partial"|"result_ref"|"late_result_discarded", "data": {...}}`,
`seq` starts at 1 and is gapless per job.

`GET /jobs/:id/events`:
- Polling (default): `{"items": [events], "page": {...}, "after", "next_after", "job": {id, state, stage, progress}, "terminal": bool}`.
- SSE (`Accept: text/event-stream`, token in a header — use `fetch` streaming, not `EventSource`): starts with `retry: 3000`,
  then `id: <seq>` / `event: <type>` / `data: <event JSON>` blocks; `: keep-alive` comments every `sse_heartbeat_s`;
  `event: end` (`{"state","after"}`) once terminal; `event: reconnect` at `sse_max_lifetime_s`. Resume with `Last-Event-ID` or `?after=`.
  At most `sse_max_streams` concurrent streams (429 `rate_limited`).

## 8. Action policy and approvals

Actions (LEDGER §7, `GET /features` -> `actions`): `ai.analyze_local` (no approval), `ai.cloud_transfer`, `ai.binary_transfer`
(disabled by default), `intel.lookup`, `intel.binary_upload` (**locked disabled**: cannot be enabled, bound or approved),
`static.tool_run` (no approval), `rules.accept`, `rules.rollback`, `deep.decompile` (no approval), `deep.code_transfer` and
`deep.reference_fetch` (both **disabled by default** at foundation level, whatever packages are installed),
`sandbox.start` (disabled until containment is verified), `sandbox.cleanup`,
`history.baseline_approve`, `history.export_raw`, `history.storage_cleanup` (added by lead in Wave 2).

Owner registration (in `init` or `register`):

```python
from sentinel.foundation.policy import Binding

def bind_lookup(ctx, target, params):               # binder(ctx, target: dict, params: dict) -> Binding
    indicators = sorted(params["indicators"])       # recompute from *current* state, never trust the client's digest
    return Binding(target_digest=digest(indicators), scope=f"investigation:{target['investigation_id']}",
                   destination=",".join(sorted(params["providers"])), budget={"max_requests": len(indicators)},
                   preview={"indicators": indicators, "providers": params["providers"]})   # config_revision=None -> settings revision

ctx.policy.register_binder("intel.lookup", bind_lookup, params_schema={...}, ttl_s=300)   # ttl capped at 900 s
```

Issue (only `POST /api/v1/approvals` with `confirm: true`; `ApprovalService.issue` refuses any other caller):
response `{"approval": {"id":"apv_…","action","status":"active","binding_digest","binding":{"v":1,"action","target_digest",
"config_revision","scope","destination","budget"},"preview","scope","created_at","expires_at","consumed_at":null}}`.
Disabled/locked action or no binder -> 503 `feature_unavailable`; action without approval requirement -> 409 `conflict`;
unknown action -> 404 `not_found`; invalid params -> 422.

Consume in your feature endpoint (before doing the privileged work):

```python
ctx.approvals.consume(req.body["approval_id"], action="intel.lookup", target=target, params=params, request_id=req.request_id)
```

The binder is re-run on current state and the approval is consumed by one atomic
`UPDATE … WHERE id AND action AND session AND binding_digest AND consumed_at IS NULL AND expires_at > now`.
Failure raises 403 `approval_invalid` with `details.reason` in `not_found, wrong_action, wrong_session, consumed, expired,
changed (target digest), stale (config revision), wrong_scope, binding_mismatch, action_disabled`, or the binder's own error
(e.g. 409 `artifact_changed`); the approval stays unconsumed in every failure case. Approvals are bound to the run's token
digest, so they die on restart. `ctx.policy.ensure_enabled(name)` gates no-approval actions.

## 9. Evidence, observations, analyses, investigations

- `ctx.evidence.add(*, kind, source, trust_class, data, investigation_id=None, observed_at=None, limitations=(), provenance=None, supersedes=None) -> Evidence`.
  `kind` matches `^[a-z]+(\.[a-z_]+)+$` (LEDGER §6 vocabulary), `trust_class` in `machine_observation, external_claim,
  model_interpretation, user_assertion`, `data` <= 1 MiB canonical JSON, `digest = sha256(canonical_json(data))`.
  Immutable; corrections use `supersedes=<old id>` (same investigation, once only; else 409 `conflict`).
  `get(id)`, `list(*, investigation_id, kind, include_superseded=True, limit, offset) -> (items, total)`,
  `bundle_digest(investigation_id)` = digest of sorted `[[id, digest], …]` of current evidence (use as `Analysis.evidence_digest`
  and in cache keys).
- `ctx.observations.record(*, target_kind, source, context, observed_at, pid=None, process_created_at=None, artifact_id=None, missing=())`;
  `process_identity(pid, created_at)` -> `"proc:<pid>:<created_at>"` or `None` when the creation time is unknown.
- `ctx.analyses.create(*, kind, tool, investigation_id=None, artifact_id=None, evidence_digest=None, tool_version=None, model=None,
  config_digest=None, status="completed", result=None, limitations=(), provenance=None, job_id=None) -> Analysis`; `get`, `list`.
- `ctx.investigations.create(target, *, notes="", actor, request_id)`, `get(id, *, with_snapshot=True)`, `list(...)`,
  `update(id, *, status, notes, expected_revision, actor, request_id)`. Status: `open | in_progress | closed`.
  Bidi controls (U+202A–U+202E, U+2066–U+2069) are removed from the target label and from every string of process/connection/
  finding snapshot records; when any were removed the snapshot carries a limitation saying so.

## 10. Artifacts

`ctx.artifacts.register(path)`, `get(id)`, `list(*, sha256, limit, offset)`, `revalidate(id)` (re-hash; raises 409 `artifact_changed`
with `details.reason` `content_changed | file_replaced | missing | <path reason>` and marks the row), `read_verified(id, max_bytes)`
(bytes only if they hash to the registered identity; 413 if larger than `max_bytes`). Accepted paths: absolute drive-letter local
regular files that resolve to themselves. Rejected with 422 and `details.errors[0].code`: `unc_path`, `device_path` (`\\?\`, `\\.\`,
`\??\`, CON/NUL/COMn…), `not_absolute`, `alternate_data_stream`, `ambiguous_path` (`..`, `.`, empty segment, trailing dot/space,
link/junction/8.3 alias), `invalid_path`, `link`, `directory`, `not_regular_file`, `out_of_scope` (`artifact_roots`); missing -> 404;
too large -> 413. Hashing is streamed; no copy of the bytes is ever stored. File identity is not runtime identity.

## 11. Outbound (`ctx.outbound`)

`request(method, url, *, purpose, policy="public"|"configured_local", headers=None, body=None, timeout_s=30, max_bytes=4 MiB,
max_redirects=3, actor="user", request_id=None) -> OutboundResponse(status, headers, body, url, redirects)`.

- `public` requests are off unless setting `network.outbound_enabled` is true (default **false**): 503 `feature_unavailable`.
  `configured_local` requests (loopback, user-registered endpoint) are not gated by that setting (lead decision after Wave 0).
- `public`: HTTPS only; every resolved address must be global unicast (403 `outbound_blocked`, `details.reason` one of
  `non_https, invalid_url, invalid_scheme, credentials_in_url, resolution_failed, loopback_address, private_address,
  link_local_address, multicast_address, unspecified_address, reserved_address, redirect_limit, local_endpoint_not_configured`);
  IPv4-mapped / 6to4 / Teredo / NAT64 embedded addresses are checked too, and site-local `fec0::/10` is `private_address`. The
  connection is pinned to the validated IP with TLS SNI + hostname verification. Redirects are re-validated hop by hop. On a
  redirect to another origin (scheme, host **or port**) only `Accept`, `Accept-Language` and `User-Agent` survive, and a request
  that still carries a body is blocked (`cross_host_redirect_with_body`), because an approval binds one destination.
- `configured_local`: http/https to loopback only, and only for endpoints registered with `ctx.outbound.allow_local_endpoint(url)`
  (`forget_local_endpoint(url)`); `localhost` maps to 127.0.0.1 without DNS. Sentinel's own port is rejected (`ValueError`).
  A redirect from a local endpoint to anything not registered is blocked, so local never silently becomes cloud.
- Errors: 413 `payload_too_large` (response cap), 504 `upstream_timeout`, 502 `upstream_error`. A header with CR/LF/control
  characters is refused before sending (502 `upstream_error`, `details={"error": "invalid_header", "header": <name>}`), and a
  `ValueError` from the transport maps to `upstream_error` with only the exception type; header values are never echoed.
- Every hop is audited (`category="outbound"`): purpose, method, host, port, path without query, status, bytes. Never headers or bodies.
- Never use `urllib`, `requests`, or raw sockets elsewhere: env proxies are not consulted here, and tests inject `resolver`/`transport`.

## 12. Credentials, redaction, audit, settings, features

- `ctx.credentials`: `available`, `set(name, secret)`, `get(name) -> str|None` (in-process only), `has(name)`, `delete(name)`,
  `list()` (names/timestamps). Names `^[a-z0-9][a-z0-9_.:-]{0,127}$` (e.g. `ai.provider.<id>`). DPAPI current-user with fixed entropy;
  ciphertext in SQLite; unavailable -> `feature_unavailable`. Never return or log secrets.
- `ctx.redactor.text(s) -> (str, changed)`, `ctx.redactor.redact(obj) -> (copy, [changed JSON paths])`. Placeholders:
  `<user> <computer> <email> <sid> <private-ip> <redacted>`; covers profile paths, configured usernames/computer names,
  account arguments (`/user:x`, `/u:x`, `--user x`, `user=x`), CLI secrets (any `--flag`/`/flag:`/`-Flag` with a whole
  pass/pwd/token/secret/key/auth/credential name segment, segments split by `-`, `_` or a camelCase change, e.g. `--api-key`,
  `-AccessToken`, not `-PassThru`/`--hotkey`/`/passive`; the space-separated value is never a following `-switch`, `/switch` or
  `(expression)`; URL `host:port/path` is not a flag), key/value secrets (`password=`, `aws_secret_access_key=`, camelCase
  `accessToken=`/`"refreshToken":`), `curl -u user:pass`/`-uuser:pass`, `sshpass`/`psexec -p`, `7z`/`rar`/`mysql -p<pw>`,
  `sqlcmd`/`osql`/`bcp -P`, `schtasks /p`/`/rp`, `net user <name> <pw>`, `net use <unc> <pw>`, `ConvertTo-SecureString <pw>`
  (and `"<pw>" | ConvertTo-SecureString`), Bearer/Basic, URL userinfo), secret query params (any name with a
  token/auth/key/sig/signature/password/secret/code/credential/session segment, e.g. `refresh_token`, `sessionToken`,
  `X-Amz-Signature`), well-known tokens (AKIA/ASIA, sk-, gh?_, github_pat_, glpat-, xox?-, Slack webhooks, AIza, sk_/rk_live|test_,
  whsec_, npm_, hf_, SendGrid, JWT, PEM keys), emails, SIDs, private/loopback/link-local IPv4 and IPv6 (incl. ULA `fc00::/7`,
  `fec0::/10`, also before a sentence-ending `.`; optional). Dict keys that name secrets are replaced wholesale. Redaction is
  linear in the string length (a 64k-char adversarial string takes well under 1 s).
- `ctx.audit.record(category, action, *, outcome="ok", actor="system", target=None, details=None, request_id=None)`;
  categories `approval, rules, outbound, job, execution, settings, artifact, credential, investigation, system`; details are redacted.
- `ctx.settings.register(key, *, schema, default, description="", owner)`, `get(key)`, `set(key, value, *, expected_revision=None)`,
  `revision()`, `all()`. Foundation key: `network.outbound_enabled` (boolean, default false).
- `ctx.features`: packages expose flags via `features(ctx)`; `ctx.features.snapshot()`, `is_enabled(name)`.

## 13. Legacy bridge

`LegacyBridge` methods (all return deep copies): `live_snapshot()`, `module_ids()`, `module_detail(mid)` (finding exclusions applied;
`None` for unknown), `module_raw(mid)` (stored scan result with NO exclusions applied, so excluded flags/rows are included; `None`
for unknown or never-run; added by lead after Wave 0), `exclusions()`, `rules_source()` -> `{"text_rules": RULES, "sev": SEV, "functions": {assess_proc, assess_conn,
flag_text, judge_vt, staging_grade, csv_table, hollows_table, level, excl_for_proc, excl_for_conn, excl_for_finding, row_key}}`,
`server_info()` -> `{port, elevated, modules}`. Production: `ServerLegacyBridge(server_module)`; tests: `FakeLegacyBridge`.

server.py hook (separate commit): `start_v1()` after `load_exclusions()` builds the app with
`default_config(port=PORT, token=TOKEN, results_dir=RESULTS)`; `v1_dispatch(h)` at the top of `do_GET`/`do_POST` routes `/api/v1`
paths to `V1.handle(h)` or answers 503 `v1_unavailable`.

## 14. Testing your package

```python
import unittest
from sentinel.foundation.jobs import JobType
from tests.support import AppEnv, FakeLegacyBridge, FakeResolver, FakeTransport, ManualClock
import sentinel.mypkg as mypkg

class MyTests(unittest.TestCase):
    def test_route(self):
        with AppEnv(packages=[mypkg], transport=FakeTransport([(200, {}, b"{}")]),
                    resolver=FakeResolver({"api.example.com": ["93.184.216.34"]})) as env:
            env.ctx.settings.set("network.outbound_enabled", True)
            r = env.client.post("/things", {"x": 1})          # TestClient adds /api/v1, X-Token, Content-Type
            self.assertEqual(r.status, 202)
            job = env.ctx.jobs.wait(r.json()["job"]["id"])
```

`AppEnv(packages=(), *, legacy=None, serve=True, data_dir=None, token=None, clock=None, resolver=None, transport=None,
protector=None, **config)`: `legacy=None` means a fresh `FakeLegacyBridge()`; `data_dir=None` means a temp dir deleted on exit;
`protector=None` makes credentials unavailable (pass `"default"` for DPAPI, or a fake object with `protect(bytes)`,
`unprotect(bytes)` and a `scheme` string); `**config` overrides `AppConfig` fields. Exposes `env.ctx`, `env.app` and
`env.client` (`get(path, auth=True, headers=None, host=None)`, `post(path, body={})`,
`request(method, path, body=None, raw_body=None, ...)`, each returning `Reply(status, headers, body)` with `.json()` and `.header()`).
Register test-only job types and binders inside tests. Never touch the real `results/`, never start legacy loops, never call
legacy `/api/run|kill|elevate|shutdown|reveal`. Run: `python -m unittest discover -s tests -t . -v`.
