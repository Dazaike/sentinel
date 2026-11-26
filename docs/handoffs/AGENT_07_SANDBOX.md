# Agent 7 handoff — isolated behavioral analysis and safety gate

Branch `agent/07-sandbox`, worktree `C:/Users/user/sentinel-wt/a07`, base `35ac244` (Wave 2 endpoint freeze).
Interface doc: `docs/api/sandbox.md` (routes with examples, capability/limitations matrix, release blockers, independent
verification procedure).

## Scope completed

- **No execution in this release (lead decision), enforced three ways:** `safety.CONTAINMENT_VERIFIED = False` (code
  constant; no route/setting/config/env/UI can change it; no settings registered by this package); production backend
  classes declare `supports_execution = False`, `containment_verified = False` and contain no launch code (their
  `prepare/start/stop` raise `feature_unavailable`); and the foundation policy keeps `sandbox.start` disabled.
  `POST /sandbox/sessions/:id/start` checks the gate **first** and returns 503 `feature_unavailable`
  (`details.feature = "sandbox.execution"`) before approvals, preflight or any backend call. No host fallback exists.
- **Backend interface** (`backends.SandboxBackend`): inspect, config snapshot, containment checks, coverage, prepare,
  approved start (receives `read_verified` so only verified bytes can be staged), status, collect, scoped stop (by the
  server-tracked `sandbox_ref`, never request input), cleanup.
- **Production backends (detection + honest checks only):** `sandboxie_plus` (install dir from uninstall key → service
  ImagePath → `%ProgramFiles%`; SbieSvc.exe + SbieDrv.sys existence; version parsed from the VS_FIXEDFILEINFO bytes or
  `DisplayVersion`; service/driver registry keys), `windows_sandbox` (`%SystemRoot%\System32|Sysnative\WindowsSandbox.exe`,
  version bytes, EditionID/CurrentBuild). Read-only `HostProbe` (env, isfile, bounded byte read, HKLM `KEY_READ`).
  No Sandboxie binary, `WindowsSandbox.exe` or DISM is ever run. Shared kernel, detectability, unread Sandboxie.ini and
  missing telemetry are explicit limitations; Sandboxie is never described as VM-equivalent.
- **Fail-closed preflight:** 10 critical checks (`backend_health`, `dedicated_session`, `artifact_identity` via
  `ctx.artifacts.revalidate`, `network_denial`, `host_secrets_isolation`, `least_privilege`, `host_mappings`,
  `resource_limits`, `collector_readiness`, `containment_verification`). fail/unknown/unreported/invalid ⇒ `blocked`;
  backend exceptions ⇒ blocked. `config_digest` over policy version + network + backend config. 600 s TTL, single use.
- **Sessions:** persisted state machine (ledger states + `starting`), atomic compare-and-set transitions with an
  append-only `sandbox_transitions` log and `execution` audit events. Start re-runs the full preflight; artifact or config
  change or check regression ⇒ session `blocked`, approval left unconsumed. Timeout (`stop_session`, part of the
  approval) stops only that session via read-path enforcement + an on-demand watchdog thread. Unconfirmed stop stays
  `stopping` (never claims success). Restart: `starting/running/stopping` → `interrupted` in `init`, never resumed; new
  starts blocked until reconciled (`POST /:id/reconcile` when the backend says the instance is absent, or approved
  cleanup).
- **Approvals:** `sandbox.start` binder binds session id, sample SHA-256, backend id, config digest, duration, timeout
  behavior and network (scope `sandbox_session:<id>`); refuses while execution is unavailable. `sandbox.cleanup` is a
  separate binder (session, state, instance digest, preserve_events). Cleanup finalizes the report/evidence first.
- **Telemetry:** normalized, immutable events (process/file/registry/network/module/enforcement; status
  successful|blocked|missing|inferred; ids, seq, timestamps with quality, source collector/version, bounded and
  sanitized untrusted strings). Gaps: collector error/unhealthy (coalesced), collector-reported loss, sequence jumps,
  malformed events, overflow; per-category coverage (`observed|partial|none`), production = `none`.
- **Report:** provisional while running, immutable when ended; no verdict; incomplete-observation warning; "quiet is not
  clean"; risk `high` (evidence-linked factors) or `unknown`, never clean; VM escalation recommendation; network policy
  off; simulated internet "reserved for a future dedicated VM"; `sandbox.report` evidence when linked to an investigation.
- **UI interfaces:** `GET /sandbox/status` (execution availability + reason, release blockers, limits, session counts,
  unreconciled sessions), `features(ctx)` with `sandbox.execution` always unavailable with the blocker reason.

## Files (all new)

`sentinel/sandbox/{__init__,safety,probe,backends,telemetry,report,service,routes,migrations}.py`,
`tests/sandbox/{__init__,mock_backend,test_detection,test_lifecycle,test_production_gate}.py`,
`docs/api/sandbox.md`, this file. `MockBackend` lives only in `tests/sandbox/mock_backend.py`.

## Interfaces & migrations

- Package contract: `MIGRATIONS`, `init(ctx)` (service, startup reconciliation, both binders), `register`, `features`.
- Migration `600 sandbox_core`: `sandbox_preflights`, `sandbox_sessions` (CHECK on state/network/timeout_behavior),
  `sandbox_transitions` (append-only triggers), `sandbox_events` (no-UPDATE trigger), `sandbox_gaps`,
  `sandbox_reports` (no-UPDATE trigger). FKs only to foundation tables (`artifacts`, `investigations`, `evidence`).
- Routes: ledger §8b Sandbox block unchanged, plus added `GET /sandbox/status`, `GET /sandbox/preflight/:id`,
  `POST /sandbox/sessions/:id/reconcile`. Added fields only (no renames/removals).

## Tests & results

Commands (worktree root):

- `python -m unittest discover -s tests/sandbox -t .` → 62 tests, OK.
- `python -m unittest discover -s tests -t . -v` → **315 tests, OK** (62 sandbox + 253 existing).

Coverage of the acceptance list: every lifecycle state incl. `cleanup_pending`/`cleaned`/`failed`/`interrupted`
(MockBackend); failed/unknown/unreported checks and backend errors block; changed artifact and changed config after
preflight block start (approval stays unconsumed); replayed, wrong-scope, expired, wrong-action and pre-restart
approvals rejected; unauthorized start (no approval, bogus approval, no token); stop/timeout touch only the dedicated
instance with `subprocess.*`, `os.kill`, `os.system`, `os.startfile` patched and asserted untouched; extra stop body
fields (`pid`, `instance`) rejected 422; watchdog timeout; telemetry loss/gaps; restart → interrupted, no resume, starts
blocked until reconciled; cleanup needs its own approval. Production: start → 503 with process primitives patched and
untouched; gate constant or policy alone cannot enable production backends; instance attributes cannot open the gate;
approvals for `sandbox.start` cannot be issued; no sandbox settings/verification routes exist; a source scan asserts the
package contains no process-creation, kill, registry-write or file-write primitives; real-host detection is read-only.
Detection tests use a fake probe and a patched `winreg` asserting `KEY_READ` access only.

## Integration steps for the lead

1. Merge the branch; append `"sentinel.sandbox"` to `DEFAULT_PACKAGES` in `sentinel/app.py`:
   `DEFAULT_PACKAGES = ("sentinel.intel", "sentinel.ai", "sentinel.rules", "sentinel.sandbox")` (plus whatever else is merged).
2. No server.py patch is required (no hooks, no loops; detection runs only on request).
3. Optional (`sentinel/app.py`, `App.close`): stop package background threads before `jobs.shutdown`:
   ```python
   svc = self.ctx.services.get("sandbox")
   if svc is not None:
       svc.close()
   ```
   Today the watchdog thread only starts when a session reaches `running`, which cannot happen in production.
4. Keep `sandbox.start` disabled in `foundation/policy.py` `DEFAULT_ACTIONS` (RB-6). Ledger §8b: please record the added
   routes/fields, state `starting`, and that `/sandbox/status` is the UI status interface.
5. Frontend (Agent 8): show `execution.reason` and `release_blockers` from `/sandbox/status`; never offer a start
   button that could look functional; render all event/report strings as plain text (`untrusted: true`).

## Unresolved questions

- Ledger state list lacks `starting`; I added it so crashes during start reconcile to `interrupted`. Please confirm.
- Should `sandbox.cleanup` be allowed for `blocked` sessions that never created anything? Implemented as yes (no
  backend call; it only finalizes the report and closes the session), so the UI has a uniform end state.

## Security implications

- The package cannot start processes: no `subprocess`/`os.startfile`/`ctypes`/`CreateProcess` anywhere (enforced by a
  source-scan test). Registry access is `KEY_READ` only; file access is existence + bounded reads of two vendor binaries'
  version resources (parsed as bytes; never loaded).
- Containment verification is not representable in data: it is a code constant AND class constants (instance
  attributes are ignored) AND the foundation policy flag.
- Stop/cleanup act on the server-stored `sandbox_ref`; requests cannot name a PID or instance (schemas reject extra fields).
- Event and report strings are untrusted, sanitized (control/bidi stripped, capped) and flagged `untrusted: true`.
- No network code; network policy is fixed to `off`; no simulated or public internet mode.

## Not implemented

- Any launch path (Sandboxie box provisioning, `.wsb` generation, `Start.exe`/`WindowsSandbox.exe` invocation) — RB-2.
- Any telemetry collector (ETW, driver, in-guest agent) — RB-3. The normalized model is tested with synthetic events.
- Independent containment verification — RB-1, procedure in `docs/api/sandbox.md` §6. No live harmless test was run:
  not authorized and not independently safe in this environment; execution stays disabled.
- Simulated internet (future dedicated VM only); SSE for sandbox events (polling with `?after=` only).
