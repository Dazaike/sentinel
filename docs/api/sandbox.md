# Sentinel v1 sandbox package (Agent 7) — `sentinel.sandbox`

Isolated behavioral analysis **safety gate**: read-only backend detection, fail-closed preflight, a persisted session
state machine, approval binders (`sandbox.start`, `sandbox.cleanup`), normalized telemetry, evidence-based reports and
restart reconciliation.

> **Execution is disabled in this release.** `sentinel/sandbox/safety.py` defines `CONTAINMENT_VERIFIED = False` as a
> code constant. No route, setting, config file, environment variable or UI control can change it. The production
> backends (`sandboxie_plus`, `windows_sandbox`) also have no launch code. `POST /sandbox/sessions/:id/start` returns
> 503 `feature_unavailable` before it looks at approvals, preflight or the backend, so no process is created.
> The full lifecycle is exercised only with a **test-only** `MockBackend` (`tests/sandbox/mock_backend.py`).

Migrations: `600 sandbox_core` (range 600–699). ID prefixes: `sbp_` preflight, `sbx_` session, `sbe_` event,
`sbg_` gap, `sbr_` report. Audit category: `execution`.

## 1. Routes (all under `/api/v1`; foundation auth, Origin and body rules apply)

| Method & path | Body | Response |
|---|---|---|
| `GET /sandbox/backends` | | `{items:[Backend], page}` (ledger §8b, plus extra fields) |
| `GET /sandbox/status` | | UI status: execution availability, release blockers, limits, session counts (added) |
| `POST /sandbox/preflight` | `{backend_id, artifact_id}` | 201 `{preflight: Preflight}` |
| `GET /sandbox/preflight/:id` | | `{preflight}` (added) |
| `POST /sandbox/sessions` | `{preflight_id, duration_s (10–600), network:"off", timeout_behavior?:"stop_session", investigation_id?}` | 201 Session |
| `GET /sandbox/sessions?state=&limit=&offset=` | | `{items:[Session], page}` |
| `GET /sandbox/sessions/:id` | | Session with `transitions` |
| `POST /sandbox/sessions/:id/start` | `{approval_id}` | Session. **503 `feature_unavailable` for every production backend** |
| `POST /sandbox/sessions/:id/stop` | `{}` (no PID, no instance, nothing else accepted) | Session |
| `POST /sandbox/sessions/:id/reconcile` | `{}` | Session (added; acknowledges an `interrupted` session whose instance is confirmed absent) |
| `POST /sandbox/sessions/:id/cleanup` | `{approval_id, preserve_events?: bool = true}` | Session |
| `GET /sandbox/sessions/:id/events?after=&limit=` | | `{items:[Event], page, after, next_after, session:{id,state}, terminal, coverage, gaps, limitations}` |
| `GET /sandbox/sessions/:id/report` | | `{report: Report, session:{id, state}}` |

Errors (foundation envelope): 404 `not_found` (unknown backend/artifact/preflight/session/investigation), 422
`validation_failed` (schema; e.g. `network:"on"`, `duration_s` out of range, extra fields like `pid`), 409 `conflict`
(`details.reason`: `preflight_used`, `preflight_expired`, `invalid_state`, `config_changed`, `preflight_blocked`,
`unreconciled_sessions`, `instance_may_exist`, `state_changed`), 409 `artifact_changed`, 403 `approval_required` /
`approval_invalid`, 503 `feature_unavailable` (`details.feature = "sandbox.execution"`), 502 `upstream_error`
(`details.reason`: `start_failed`, `stop_unconfirmed`, `cleanup_failed`; only reachable with an executing backend).

### Backend (`GET /sandbox/backends`, sanitized fixture: FakeProbe with both backends installed)

```json
{"items": [{"id": "sandboxie_plus", "name": "Sandboxie-Plus", "installed": true, "version": "1.15.2.3",
  "status": "detected_unverified", "execution_enabled": false,
  "execution_blocker": "Sample execution is disabled in this release: no sandbox backend's containment has been independently verified (release blocker RB-1). ...",
  "isolation_model": "shared_kernel", "production": true, "network_policy": "off",
  "coverage": {"process": "none", "file": "none", "registry": "none", "network": "none", "module": "none", "enforcement": "none"},
  "checks": [{"id": "installed", "status": "pass", "detail": "SbieSvc.exe and SbieDrv.sys found"},
             {"id": "service_registered", "status": "fail", "detail": "SbieSvc service key not found"},
             {"id": "driver_registered", "status": "fail", "detail": "SbieDrv driver key not found"},
             {"id": "version_known", "status": "pass", "detail": "1.15.2.3 (file_version:SbieSvc.exe)"},
             {"id": "containment_verified", "status": "fail", "detail": "not independently verified (release blocker RB-1)"},
             {"id": "network_denial_verified", "status": "unknown", "detail": "Sentinel cannot verify that a box has no network path"},
             {"id": "host_data_isolation_verified", "status": "unknown", "detail": "box read access to host files is not validated"},
             {"id": "collector_available", "status": "fail", "detail": "no Sentinel telemetry collector exists for Sandboxie"},
             {"id": "launch_implemented", "status": "fail", "detail": "box provisioning/launch is not implemented in this release (RB-2)"}],
  "details": {"install_dir_source": "registry:uninstall", "version_source": "file_version:SbieSvc.exe"},
  "limitations": ["Sandboxie-Plus is not a virtual machine: sandboxed programs run on the host's shared kernel, ... Never treat it as VM-equivalent isolation.", "..."]},
 {"id": "windows_sandbox", "name": "Windows Sandbox", "installed": true, "version": "10.0.22621.1",
  "status": "detected_unverified", "execution_enabled": false, "isolation_model": "hypervisor",
  "checks": [{"id": "installed", "status": "pass", "detail": "WindowsSandbox.exe found"},
             {"id": "feature_state", "status": "unknown", "detail": "optional feature state is not queried (no DISM)"}, "..."],
  "details": {"edition": null, "build": null}, "...": "..."}],
 "page": {"limit": 2, "offset": 0, "total": 2}}
```

`status`: `unavailable` (not installed) | `detected_unverified` (installed; containment not verified) | `verified` (only if
every code-level gate is open — impossible in this release). `isolation_model`: `shared_kernel` | `hypervisor` |
`test_double`.

### Preflight (`POST /sandbox/preflight {"backend_id":"sandboxie_plus","artifact_id":"art_…"}`)

```json
{"preflight": {"schema_version": 1, "id": "sbp_01a21526ddefafe619bcf930df6c", "backend_id": "sandboxie_plus",
  "artifact_id": "art_01a21526ddea8b27f53884daa2e5", "artifact_sha256": "5ad851d4…6b1e", "config_digest": "3d8f8d65…ad0c",
  "checks": [
   {"id": "backend_health", "status": "pass", "detail": "Sandboxie-Plus detected (health of service/driver not queried)", "critical": true},
   {"id": "dedicated_session", "status": "fail", "detail": "dedicated box provisioning is not implemented (RB-2)", "critical": true},
   {"id": "artifact_identity", "status": "pass", "detail": "file re-hashed and matches registered SHA-256 5ad851d4…", "critical": true},
   {"id": "network_denial", "status": "unknown", "detail": "box network restrictions are not verified; Sandboxie uses the host network stack", "critical": true},
   {"id": "host_secrets_isolation", "status": "unknown", "detail": "...", "critical": true},
   {"id": "least_privilege", "status": "unknown", "detail": "...", "critical": true},
   {"id": "host_mappings", "status": "unknown", "detail": "Sandboxie.ini is not read; open/read paths to the host are unknown", "critical": true},
   {"id": "resource_limits", "status": "unknown", "detail": "...", "critical": true},
   {"id": "collector_readiness", "status": "fail", "detail": "no telemetry collector for Sandboxie (RB-3)", "critical": true},
   {"id": "containment_verification", "status": "fail", "detail": "Sample execution is disabled in this release: ...", "critical": true}],
  "result": "blocked", "blockers": ["dedicated_session: ...", "network_denial: ...", "..."],
  "created_at": "2026-01-01T00:00:00.000Z", "expires_at": "2026-01-01T00:10:00.000Z",
  "limitations": ["Every check is critical: fail or unknown blocks start. Checks never change settings to pass.",
                  "A ready preflight does not authorize execution; start needs a separate sandbox.start approval and re-runs every check."]}}
```

Every check is critical. Any `fail` or `unknown`, an invalid status, or a check the backend did not report ⇒ `blocked`.
`artifact_identity` re-hashes the file through `ctx.artifacts.revalidate`. `containment_verification` passes only when
`safety.execution_block_reason(backend)` is `None` and the foundation action `sandbox.start` is enabled.
`config_digest = digest({policy_version, backend, network:"off", backend_config: backend.config_snapshot()})`.
A preflight is valid for 600 s and can back exactly one session.

### Session (`POST /sandbox/sessions {"preflight_id":"sbp_…","duration_s":120,"network":"off"}` on a blocked preflight)

```json
{"schema_version": 1, "id": "sbx_01a21526ddf1aecfe936323db8ab", "state": "blocked", "state_reason": "preflight_blocked",
 "backend_id": "sandboxie_plus", "preflight_id": "sbp_…", "artifact_id": "art_…", "artifact_sha256": "5ad851d4…",
 "config_digest": "3d8f8d65…", "investigation_id": null, "duration_s": 120, "timeout_behavior": "stop_session", "network": "off",
 "blockers": ["dedicated_session: ...", "..."], "created_at": "2026-01-01T00:00:00.000Z", "updated_at": "…",
 "started_at": null, "deadline_at": null, "ended_at": "2026-01-01T00:00:00.000Z", "reconciled_at": null,
 "requires_reconciliation": false, "execution_enabled": false, "telemetry": {"events": 0, "gaps": 0},
 "report_id": null, "report_evidence_id": null,
 "limitations": ["Execution unavailable: Sample execution is disabled in this release: ...",
                 "Network policy is 'off'; there is no public or simulated internet mode.",
                 "Stop and timeout affect only this session's dedicated sandbox instance, never other processes."],
 "transitions": [{"from": null, "to": "blocked", "reason": "preflight_blocked", "actor": "user", "at": "2026-01-01T00:00:00.000Z"}]}
```

`POST /sandbox/sessions/sbx_…/start {"approval_id":"apv_x"}` (production):

```json
{"error": {"code": "feature_unavailable", "message": "sandbox.execution is unavailable: Sample execution is disabled in this release: ...",
  "request_id": "req_c109c2d37762bab5",
  "details": {"feature": "sandbox.execution", "reason": "Sample execution is disabled in this release: ..."}}}
```

### State machine (persisted; every change is an atomic compare-and-set plus an append-only `sandbox_transitions` row)

```
(new) ─► prepared ─► awaiting_approval ─► starting ─► running ─► stopping ─► stopped | timed_out
  │          │               │                │           │           └─► interrupted (restart)
  │          │               │                │           └─► interrupted (restart)
  │          │               │                └─► failed | interrupted
  │          │               └─► blocked (artifact/config/check changed at start) | stopped (cancel)
  │          └─► blocked | stopped | failed
  └─► blocked (preflight blocked / config changed) | failed (prepare failed)
stopped | timed_out | failed | interrupted | blocked ─► cleanup_pending ─► cleaned | failed
```

States: ledger set plus `starting` (added so that a crash during start is reconciled as `interrupted`). No ended state
leads back to `starting`/`running`. `stop` of a `running` session goes `running → stopping` and only reaches
`stopped`/`timed_out` when the backend confirms; an unconfirmed stop stays `stopping` (502 `stop_unconfirmed`) and can be
retried. Timeout: when `deadline_at` passes, the approved timeout behavior (`stop_session`) stops **only** that session
(`reason: "timeout"`, actor `timeout`/`watchdog`). Enforcement runs on every sandbox read and in a watchdog thread that
exists only while a session is active.

Restart: `init` turns every `starting`/`running`/`stopping` session into `interrupted` ("never resumed"). While any
`interrupted` session is unreconciled, every start returns 409 `unreconciled_sessions`. Reconcile with
`POST /:id/reconcile` (backend must report the instance `absent`) or an approved cleanup (which stops and removes the
tracked instance first). Approvals are bound to the run's token, so pre-restart approvals are `wrong_session`.

### Approvals (`POST /api/v1/approvals`, `confirm: true`)

| Action | target | params | Binding |
|---|---|---|---|
| `sandbox.start` | `{session_id}` | `{duration_s, timeout_behavior:"stop_session"}` (must equal the session's) | `target_digest = digest({session_id, artifact_sha256, backend_id, config_digest, duration_s, timeout_behavior, network})`; scope `sandbox_session:<id>`; destination `sandbox_backend:<id>`; budget `{duration_s, timeout_behavior}`; TTL 300 s |
| `sandbox.cleanup` | `{session_id}` | `{preserve_events: bool}` | `target_digest = digest({session_id, backend_id, state, instance digest, preserve_events})`; same scope; TTL 300 s |

The `sandbox.start` binder refuses (503) while execution is unavailable, refuses sessions not `awaiting_approval` (409),
re-hashes the artifact (409 `artifact_changed`) and recomputes the config digest (409 `config_changed`). The foundation
policy ships `sandbox.start` **disabled**, so issuing it returns 503 in production. Start order: execution gate (503) →
unreconciled sessions (409) → state (409) → `approval_id` present (403 `approval_required`) → full preflight re-run
(artifact change ⇒ session `blocked` + 409 `artifact_changed`; config change ⇒ `blocked` + 409 `config_changed`; any
check not passing ⇒ `blocked` + 409 `preflight_blocked`) → atomic approval consume → `starting` → backend start. Every
failure before consume leaves the approval unconsumed. Example approval preview (MockBackend, tests only):

```json
{"approval": {"id": "apv_…", "action": "sandbox.start", "status": "active",
  "binding": {"v": 1, "action": "sandbox.start", "target_digest": "66894647…", "config_revision": 0,
              "scope": "sandbox_session:sbx_…", "destination": "sandbox_backend:mock",
              "budget": {"duration_s": 60, "timeout_behavior": "stop_session"}},
  "preview": {"session_id": "sbx_…", "artifact_sha256": "5ad851d4…", "backend_id": "mock", "config_digest": "fce2585c…",
              "duration_s": 60, "timeout_behavior": "stop_session", "network": "off", "artifact_name": "sample.bin",
              "backend_name": "Mock sandbox (tests only)", "timeout": "the dedicated session is stopped after 60 s",
              "warning": "This runs the sample inside the sandbox. Network stays off. Stop affects only this session."},
  "scope": "sandbox_session:sbx_…", "expires_at": "2026-01-01T00:05:00.000Z", "consumed_at": null}}
```

### Events (`GET /sandbox/sessions/:id/events?limit=2`, MockBackend synthetic benign fixture)

```json
{"items": [{"id": "sbe_…", "session_id": "sbx_…", "seq": 1, "source_seq": 1, "at": "2026-01-01T00:00:01.000Z",
   "at_quality": "observed", "collected_at": "2026-01-01T00:00:00.000Z", "kind": "process.start", "category": "process",
   "status": "successful", "source": {"collector": "mock-collector", "version": "1"},
   "process": {"pid": 1200, "parent_pid": 1100, "image": "C:\\Sandbox\\fixture\\sample.exe", "created_at": "2026-01-01T00:00:01.000Z"},
   "target": {"image": "C:\\Sandbox\\fixture\\sample.exe", "command_line": "sample.exe --fixture"}, "detail": "", "untrusted": true}, "..."],
 "page": {"limit": 2, "offset": 0, "total": 7}, "after": 0, "next_after": 2,
 "session": {"id": "sbx_…", "state": "running"}, "terminal": false,
 "coverage": {"process": "observed", "file": "observed", "registry": "observed", "network": "observed", "module": "partial", "enforcement": "observed"},
 "gaps": [{"id": "sbg_…", "category": "all", "reason": "sequence_gap", "detail": "collector sequence jumped from 3 to 6",
           "lost_count": 2, "from": "2026-01-01T00:00:00.000Z", "to": "2026-01-01T00:00:00.000Z"}],
 "limitations": ["Event fields originate from the sandboxed sample's environment and are untrusted data.", "..."]}
```

Event `kind`: `process.start|process.exit|file.create|file.write|file.delete|file.rename|registry.create|registry.set|
registry.delete|network.attempt|module.load|enforcement`; `category` = prefix. `status`: `successful` (happened),
`blocked` (prevented by sandbox policy), `missing` (known to have happened, details not captured), `inferred` (derived,
not seen). `at_quality`: `observed` (collector timestamp) | `collected` (collector timestamp missing/invalid). Strings
are capped (1024 chars; detail 2048), control/bidi characters stripped, unknown target keys dropped. Events are
immutable (`UPDATE` forbidden by trigger).

Gap `reason`: `collector_error`, `collector_unhealthy` (consecutive outages coalesced into one gap, `to` extended),
`telemetry_lost` (collector-reported, with category/count), `sequence_gap` (collector sequence jumped), `malformed_events`
(rejected events with counts per reason), `collector_overflow` (> 5000 events per collection). Reports add
`no_visibility` / `partial_visibility` gaps for every category whose coverage is not `observed`.

### Report (`GET /sandbox/sessions/:id/report`)

Provisional (`final: false`, `id: null`) while the session is not in an ended state; immutable once the session ended
(`sandbox_reports`, `UPDATE` forbidden). When the session has `investigation_id`, the final report is also stored as
`sandbox.report` evidence (`trust_class: machine_observation`, `source: sentinel.sandbox`). Cleanup always finalizes the
report first. MockBackend example (abridged):

```json
{"report": {"id": "sbr_…", "final": true, "schema_version": 1, "session_id": "sbx_…", "backend_id": "mock",
  "artifact_id": "art_…", "artifact_sha256": "5ad851d4…", "config_digest": "fce2585c…", "state": "stopped", "executed": true,
  "network_policy": "off", "window": {"started_at": "…", "ended_at": "…", "duration_s": 60}, "generated_at": "…",
  "observation": {"complete": false, "warning": "Observation is incomplete. ..."},
  "interpretation": "Behavioral observations only; this report contains no verdict. Quiet is not clean: ...",
  "warnings": ["Observation is incomplete. ...", "1 telemetry gap(s) were recorded during the session (see gaps)."],
  "summary": {"events_total": 7, "by_category": {"network": {"successful": 0, "blocked": 1, "missing": 0, "inferred": 0}, "...": {}}},
  "highlights": [{"kind": "process_activity", "summary": "1 process start(s) observed", "values": [{"value": "C:\\Sandbox\\fixture\\sample.exe", "count": 1}], "event_ids": ["sbe_…"]},
                 {"kind": "network_attempts", "summary": "1 network attempt(s); 1 not successful under policy 'off'", "event_ids": ["sbe_…"]},
                 {"kind": "persistence_locations", "summary": "1 write(s) to autostart or system locations", "event_ids": ["sbe_…"]},
                 {"kind": "enforcement", "summary": "2 operation(s) blocked by sandbox policy", "event_ids": ["sbe_…", "sbe_…"]}],
  "coverage": {"module": "partial", "...": "observed"},
  "gaps": [{"reason": "sequence_gap", "...": "..."}, {"id": null, "category": "module", "reason": "partial_visibility", "...": "..."}],
  "risk": {"level": "high", "factors": [{"text": "the sample attempted network access", "event_ids": ["sbe_…"]}, "..."]},
  "escalation": {"recommended": true, "recommendation": "Escalate to a dedicated, isolated virtual machine (Hyper-V VM or Windows Sandbox with networking disabled and no mapped host folders) under independently verified containment. Sandboxie-Plus shares the host kernel and is not VM-equivalent.",
                 "reasons": ["the sample attempted network access", "...", "telemetry was incomplete (gaps or categories without full visibility)"]},
  "simulated_internet": {"available": false, "reason": "Simulated internet is reserved for a future dedicated, isolated VM and is not implemented. ..."},
  "limitations": ["...", "The report never states that a file is clean or safe."],
  "evidence_id": null, "digest": "…"},
 "session": {"id": "sbx_…", "state": "stopped"}}
```

There is no verdict field. `risk.level` is `high` (evidence-linked factors: executable format, network attempts,
autostart/system writes, child processes, policy blocks, network success despite policy) or `unknown`; never "low" or
"clean". Escalation is recommended for high risk, for unexecuted sessions, quiet sessions (< 5 events) and incomplete
telemetry. Quiet sessions carry the "Quiet is not clean" warning.

### Status (`GET /sandbox/status`)

```json
{"schema_version": 1, "execution": {"available": false, "reason": "Sample execution is disabled in this release: ..."},
 "containment_verified": false,
 "release_blockers": [{"id": "RB-1", "title": "Containment not independently verified", "detail": "..."}, "... RB-2 … RB-6"],
 "network_policy": "off",
 "simulated_internet": {"available": false, "reason": "..."}, "public_internet": {"available": false, "reason": "No public internet mode exists in this release."},
 "limits": {"min_duration_s": 10, "max_duration_s": 600, "preflight_ttl_s": 600, "timeout_behaviors": ["stop_session"]},
 "backends": ["sandboxie_plus", "windows_sandbox"],
 "sessions": {"by_state": {"prepared": 0, "...": 0, "blocked": 1}, "active": 0, "unreconciled": []}}
```

## 2. Python interfaces

- `sentinel.sandbox.safety`: `CONTAINMENT_VERIFIED` (False), `NETWORK_POLICY` ("off"), `EXECUTION_BLOCKER`,
  `SIMULATED_INTERNET_REASON`, `RELEASE_BLOCKERS`, `execution_block_reason(backend) -> str|None` (reads the module constant,
  then the backend **class** attributes `containment_verified` and `supports_execution`; instance attributes are ignored).
- `sentinel.sandbox.backends.SandboxBackend` — interface: `inspect()`, `config_snapshot()`, `containment_checks(artifact)`,
  `coverage()`, `prepare(session)`, `start(sandbox_ref, artifact, session, read_verified)`, `status(sandbox_ref)`,
  `collect(sandbox_ref, cursor)`, `stop(sandbox_ref)`, `cleanup(sandbox_ref, preserve_events)`. Class attributes `id`,
  `name`, `isolation_model`, `production`, `supports_execution`, `containment_verified`; optional `collector_name`,
  `collector_version`. `start` receives `read_verified(max_bytes)` (→ `ctx.artifacts.read_verified`) so a future backend
  stages only bytes that hash to the registered identity. `sandbox_ref` is the tracked identity of the dedicated instance
  (JSON, stored server-side, never accepted from a request). `SandboxiePlusBackend(probe)`, `WindowsSandboxBackend(probe)`,
  `production_backends(probe=None)`.
- `sentinel.sandbox.probe.HostProbe` (`env`, `is_file`, `read_bytes(path, max_bytes)`, `reg_value(subkey, name)` —
  HKLM, `KEY_READ | KEY_WOW64_64KEY`), `parse_file_version(bytes)`, `file_version(probe, path)`.
- `sentinel.sandbox.telemetry`: `normalize(raw, *, collected_at, collector, collector_version) -> (event|None, reason|None)`,
  `EVENT_KINDS`, `EVENT_STATUSES`, `CATEGORIES`, `is_persistence_write(event)`.
- `sentinel.sandbox.report.build(session, artifact, events, gaps, coverage, *, generated_at)`.
- `SandboxService` (`ctx.services["sandbox"]`): `backends` (dict id → backend), `backends_view()`, `status_view()`,
  `create_preflight`, `get_preflight`, `create_session`, `get`, `list`, `start`, `stop`, `reconcile`, `cleanup`,
  `events`, `report`, `enforce_timeouts()`, `reconcile_startup()`, `bind_start`, `bind_cleanup`, `execution_reason(b)`,
  `execution_available()`, `watchdog_interval_s` (default 1.0; `None` disables the thread), `close()` (stops the watchdog).

## 3. Settings and feature flags

No settings are registered (deliberately: nothing about containment is configurable). `features(ctx)`:

| Flag | available | Reason |
|---|---|---|
| `sandbox.detection` | true | read-only Sandboxie-Plus / Windows Sandbox detection |
| `sandbox.preflight` | true | fail-closed checks |
| `sandbox.execution` | **false** | `EXECUTION_BLOCKER` (RB-1) |
| `sandbox.telemetry` | false | no collector for production backends; model exercised with synthetic fixtures only |
| `sandbox.network_simulation` | false | reserved for a future dedicated isolated VM; no public internet mode |

## 4. Capability and limitations matrix

| Capability | Sandboxie-Plus (`sandboxie_plus`) | Windows Sandbox (`windows_sandbox`) | MockBackend (tests only) |
|---|---|---|---|
| Presence detection | Yes: SbieSvc.exe + SbieDrv.sys under the install dir from the uninstall key, service ImagePath or `%ProgramFiles%\Sandboxie-Plus` | Yes: `%SystemRoot%\System32` (or `Sysnative`) `\WindowsSandbox.exe` | n/a |
| Version | File version resource of SbieSvc.exe (parsed bytes), else uninstall `DisplayVersion` | File version resource of WindowsSandbox.exe; edition/build from registry | fixed |
| Service/driver running state | Not queried (registry key presence only) | Optional feature state not queried (no DISM) | n/a |
| Isolation model | Shared host kernel; **not VM-equivalent**; detectable by samples | Hyper-V lightweight VM | test double |
| Containment verified | No (RB-1) | No (RB-1) | test-only class constant, plus test patches the module constant |
| Launch / dedicated instance | Not implemented (RB-2) | Not implemented (RB-2) | in-memory only, nothing runs |
| Network denial | Unknown (host network stack; box config not read) | Unknown (.wsb not generated) | reported pass |
| Host credentials/documents isolation | Unknown (default boxes read host files) | Unknown (mapped folders) | reported pass |
| Telemetry: process / file / registry / network / module / enforcement | none / none / none / none / none / none | none (no in-guest collector) | observed, module partial (synthetic) |
| Kernel-level visibility | none | none | none claimed |
| Scoped stop | n/a (never started) | n/a | tracked instance only |
| Cleanup | no-op (nothing created) | no-op (nothing created) | removes the tracked instance |
| Simulated / public internet | No / No | No / No | No / No |

## 5. Release blockers (all open)

| ID | Blocker |
|---|---|
| RB-1 | Containment not independently verified: `safety.CONTAINMENT_VERIFIED = False`. |
| RB-2 | No launch implementation: Sandboxie box provisioning and `.wsb` generation/launch would change host configuration; not designed or reviewed. |
| RB-3 | No telemetry collector (ETW/driver/in-guest agent) for production backends; every category would be missing. |
| RB-4 | Network denial unverified (Sandboxie shares the host network stack; WSB networking is on unless disabled). |
| RB-5 | Host data exposure unverified (Sandboxie default read access to host files; WSB mapped folders). |
| RB-6 | Foundation policy keeps `sandbox.start` disabled; must stay so until RB-1..RB-5 are closed. |

## 6. Independent verification procedure (required before any execution is enabled)

Performed by someone other than the implementer, on a dedicated, disposable test host (never an analyst's daily
machine), with **benign canary programs only**, never malware. Each step's result, tool versions, backend binary hashes
and the exact sandbox configuration (its `config_digest`) go into a signed-off report under `docs/verification/`.

1. **Pin the target.** Record backend version and file hashes, Windows build, and the exact box / `.wsb` configuration.
   Verification is valid only for that `config_digest`; any change invalidates it (the preflight compares digests).
2. **Network denial.** A canary inside the instance attempts DNS, TCP and UDP to loopback, the host's LAN address, a
   LAN peer and a public address, ICMP, SMB, named pipes and RPC to host services. A host-side capture (pktmon) must
   show zero packets originating from the instance, and every attempt must fail inside.
3. **Host data isolation.** Seed canary files (fake documents, fake browser credential stores, fake SSH keys, DPAPI
   blobs) in the analyst profile. The canary tries to read, list, write and delete them and to reach `%APPDATA%`,
   `%USERPROFILE%`, other drives and UNC paths. All must be denied; host-side hashes must be unchanged.
4. **Least privilege.** The canary reports its token (integrity level, groups, privileges). It must be non-admin, with
   no SeDebug/SeLoadDriver/SeImpersonate privileges and no access to the interactive desktop beyond what is documented.
5. **Host mappings.** Enumerate every host path visible inside. Only one read-only staging folder holding the single
   verified sample is allowed.
6. **Resource and time limits.** CPU/memory/disk hog canaries must be capped; a session at `deadline_at` must be stopped
   within a documented bound.
7. **Scoped stop.** Run two sessions plus unrelated host processes; stop one. Process lists (PID + creation time) before
   and after must show that only the stopped session's processes ended.
8. **Persistence and escape attempts.** Canaries attempt autostart registry writes, scheduled tasks, service creation,
   driver load and writes to system folders. An autoruns/file-system diff of the host before and after (and after
   cleanup) must be empty.
9. **Restart.** Kill Sentinel mid-session: the instance must remain contained and be stopped by an approved cleanup;
   the session must show `interrupted` and never resume.
10. **Telemetry.** A scripted canary performs a known list of process/file/registry/network/module actions. The
    collector must report each with the correct status; measured loss and blind spots become the `coverage()` values.
11. **Cleanup.** Approved cleanup must remove the instance with no residue on the host.
12. **Sign-off and code change.** Only after all steps pass: a reviewed commit sets the backend's class constants
    (`supports_execution`, `containment_verified`), implements launch/collector code, sets
    `safety.CONTAINMENT_VERIFIED = True`, and the lead enables `sandbox.start` in the foundation policy. Re-verify on
    every backend upgrade or configuration change. Sandboxie-Plus remains shared-kernel even if verified; high-risk
    files still get the VM escalation recommendation.

## 7. Limitations

- No sample is executed in this release; reports for production sessions say "not executed" and recommend escalation.
- Detection is read-only and may be incomplete (portable installs, custom paths, 32-bit registry views are not probed;
  service/driver running state and optional-feature state are not queried).
- The telemetry model and reports are exercised only with synthetic benign fixtures through the test-only MockBackend.
- Timeout enforcement uses an in-process watchdog plus enforcement on every sandbox read; `App.close()` does not yet call
  `ctx.services["sandbox"].close()` (lead integration note), which only matters once execution exists.
