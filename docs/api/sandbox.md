# Sentinel v1 sandbox package — `sentinel.sandbox`

Runs a **staged copy** of a registered file inside one dedicated, locked-down **Sandboxie-Plus** box and watches it.
Windows Sandbox is detection-only ("not supported for running yet"). Sentinel **verifies configuration**: it reads the box
settings back from Sandboxie and refuses to run if they differ from the expected ones. It does **not** claim VM-grade
isolation: Sandboxie shares the host kernel (see §7).

Migrations: `600 sandbox_core`. ID prefixes: `sbp_` preflight, `sbx_` session, `sbe_` event, `sbg_` gap, `sbr_` report.
Audit category: `execution`. Actions: `sandbox.start`, `sandbox.cleanup`, `sandbox.setup` (all approval-gated, all enabled by
default; the owner can disable `sandbox.start` in the action policy).

## 1. The live readiness gate

There is no "verified" constant. `SandboxService.gate(backend)` is recomputed at preflight, session creation, approval and
**start** (the start re-reads everything; a slow backend's steps may be reused for ~3 s by read-only views only):

| Step id | Passes when | `fix` on failure |
|---|---|---|
| `installed` | SbieSvc.exe, SbieDrv.sys, Start.exe and SbieIni.exe exist under the install dir | `install_sandboxie` |
| `engine_running` | `SbieDrv` and `SbieSvc` are RUNNING (service control manager, read-only) | `start_services` (needs admin) |
| `box_ready` | box `SentinelLab` exists and its configuration, **read back** with `SbieIni.exe query`, equals the expected one (§4) | `prepare_box` (needs admin) |
| `limits_accepted` | setting `sandbox.shared_kernel_ack` is `true` (shared-kernel backends only) | `accept_limits` |
| `policy` (only when failing) | foundation action `sandbox.start` is enabled | none |

Any step that is not `pass` blocks. The class attribute `supports_execution` decides whether a backend can run at all
(instance attributes are ignored). `fix` is `{"action", "label", "needs_admin"}`; the UI turns it into a button.

## 2. Routes (all under `/api/v1`)

| Method & path | Body | Response |
|---|---|---|
| `GET /sandbox/backends` | | `{items:[Backend], page}` |
| `GET /sandbox/status` | | UI status: `execution{available,reason,fix}`, `setup{backend_id,name,ready,steps[],setup_steps[]}`, `limitations[]`, limits, session counts |
| `POST /sandbox/setup/start-services` | `{approval_id, backend_id?="sandboxie_plus"}` | `{setup:{backend_id,step,ok,message,needs_admin}, status}` (HTTP 200 even when `ok` is false) |
| `POST /sandbox/setup/prepare-box` | same | same |
| `POST /sandbox/preflight` | `{backend_id, artifact_id}` | 201 `{preflight}` |
| `GET /sandbox/preflight/:id` | | `{preflight}` |
| `POST /sandbox/sessions` | `{preflight_id, duration_s (10–600), network:"off", timeout_behavior?, investigation_id?}` | 201 Session |
| `GET /sandbox/sessions?state=&limit=&offset=` / `GET /sandbox/sessions/:id` | | list / Session with `transitions` |
| `POST /sandbox/sessions/:id/start` | `{approval_id}` | Session |
| `POST /sandbox/sessions/:id/stop` | `{}` | Session |
| `POST /sandbox/sessions/:id/reconcile` | `{}` | Session |
| `POST /sandbox/sessions/:id/cleanup` | `{approval_id, preserve_events?}` | Session |
| `GET /sandbox/sessions/:id/events?after=&limit=` | | `{items, page, after, next_after, session, terminal, coverage, gaps, limitations}` |
| `GET /sandbox/sessions/:id/report` | | `{report, session}` |

Settings: `sandbox.shared_kernel_ack` (boolean, default `false`, owner `sandbox`), set through `POST /settings`.

Errors (foundation envelope): 404 `not_found`, 422 `validation_failed`, 409 `conflict` (`details.reason`: `preflight_used`,
`preflight_expired`, `invalid_state`, `config_changed`, `preflight_blocked`, `unreconciled_sessions`, `session_active`
(one session per box), `instance_may_exist`, `state_changed`), 409 `artifact_changed`, 403 `approval_required` /
`approval_invalid`, 503 `feature_unavailable` (`details.feature = "sandbox.execution"`, `details.reason` = the first failing
step's plain-language text), 502 `upstream_error` (`details.reason`: `start_failed`, `stop_unconfirmed`, `cleanup_failed`;
`details.why` = plain cause).

### Backend item

`{id, name, installed, version, status: unavailable|not_supported|needs_setup|disabled|ready, execution_enabled,
execution_blocker, execution_fix, readiness:{ready, steps[]}, isolation_model, network_policy:"off", coverage, checks[],
details, limitations}`. Sandboxie coverage: process `partial`, file `partial`, registry/network/module/enforcement `none`.
Windows Sandbox: all `none`, `status: not_supported`.

### Preflight

Checks (all critical, any non-`pass` blocks): `backend_health`, `dedicated_session`, `artifact_identity` (re-hash),
`network_denial`, `host_secrets_isolation`, `least_privilege`, `host_mappings`, `resource_limits`, `collector_readiness`,
`execution_gate`. Each is `{id,status,detail,critical,fix}`. `config_digest` covers the backend config snapshot including a digest
of the box configuration read back; it changes if the box is edited between preflight and start (`config_changed`). A
preflight is valid 600 s and backs one session.

## 3. Setup actions (user click + `sandbox.setup` approval)

Approval: `POST /approvals {action:"sandbox.setup", target:{backend_id, step:"start_services"|"prepare_box"}, params:{}, confirm:true}`.
The preview lists the exact commands / settings; the binding covers backend, step and that plan. Audited as
`sandbox.setup.<step>`.

* `start_services`: `sc start SbieDrv`, `sc start SbieSvc` (admin required; "not elevated" is reported plainly with `needs_admin`).
* `prepare_box`: refused while a session runs. If the box section exists it is reset (`SbieIni set SentinelLab * ""`), then every
  expected setting is written with `SbieIni set/append`, then read back and verified. **Only the section `SentinelLab` is
  ever written**; no global setting, no other box. `SbieIni` exit codes are unreliable, so success means the read-back matched.

## 4. Expected box configuration (`SentinelLab`)

`Enabled=y`, `ConfigLevel=10`, `FileRootPath=%SystemDrive%\Sandbox\%USER%\%SANDBOX%`, `DropAdminRights=y`,
`BlockNetworkFiles=y`, `AllowNetworkAccess=n`, `NetworkAccess=*,Block`, `ClosedFilePath` for the network devices (`\Device\afd*`,
`ip`, `tcp`, `udp`, … the list Sandboxie-Plus uses for "block by denying access to network devices"), for personal/credential folders
(Documents, Desktop, Downloads, Pictures, Videos, Music, OneDrive, `.ssh`, `.aws`, `.azure`, `.kube`, `.docker`, `.gnupg`, saved
credentials/vaults, Chrome/Edge/Brave/Vivaldi/Firefox/Opera profiles, Signal/Discord/Telegram) and for Sentinel's own
`sentinel.db*`, `backups`, `uploads`; `ProcessLimit=64`, `ProcessMemoryLimit=1 GiB`, `TotalMemoryLimit=2 GiB`.
Verification: exact match for the scalar settings, superset for `ClosedFilePath`, **no** `Open*/Read*/Write*/Normal*` settings in
the box or (via Sandboxie's global fallback) in `GlobalSettings`, and no unexpected settings in the box section. Privacy mode and
security-hardened mode need a supporter certificate and are not used.

## 5. Launch, stop, cleanup, telemetry

* **Staging:** `read_verified` bytes are written to `<data_dir>/sandbox/staging/<session id>/<sanitized name>`; the registered original is never run.
* **Launch:** `Start.exe /box:SentinelLab /silent /hide_window <staged path>` (cwd = staging folder, curated environment without
  Sentinel's variables, never `/elevate`). Before launch the box is terminated and emptied (`/terminate`, `delete_sandbox_silent`).
* **Scoped stop:** `Start.exe /box:SentinelLab /terminate`, retried and confirmed by `/listpids` being empty and tracked PIDs gone
  from the host; otherwise the session stays `stopping` (`stop_unconfirmed`). No PID or instance is accepted from a request. The
  timeout watchdog (1 s) stops only the running session.
* **Cleanup (approved):** terminate, `delete_sandbox_silent`, wait for the container to vanish, remove the session's staging folder.
  Refused while another session is active (one session per box).
* **Collector (polled each second by the watchdog and on every events read):** `process.start/exit` from `/listpids` plus host
  process info (image, parent, creation time; Sandboxie's own helper programs from the install dir are skipped); `file.create/write/delete`
  from a diff of the box file container, mapped back to host paths (`drive\C\…`, `user\current\…`, `user\all\…`, `share\…`).
  Registry (`RegHive` is **not** parsed or loaded), network attempts and module loads are **not observed**. Short-lived programs and
  files between two polls can be missed; deletes of host files are not observable.
* **Restart:** unchanged: `starting/running/stopping` become `interrupted`, never resumed; reconcile needs the box to be empty,
  otherwise an approved cleanup stops and removes it.

## 6. State machine, approvals, events, reports

States: `prepared → awaiting_approval → starting → running → stopping → stopped|timed_out`, `interrupted` on restart, `blocked`,
`failed`; ended states → `cleanup_pending → cleaned|failed`. Every change is a compare-and-set plus an append-only transition row.
Start order: live gate (503) → unreconciled sessions (409) → one-session-per-box (409) → state → `approval_id` (403) → full re-check
(artifact change ⇒ `blocked` + 409; config/check change ⇒ `blocked`) → atomic approval consume → `starting` → backend start.
`sandbox.start` binds session, artifact SHA-256, backend, `config_digest`, duration, timeout behavior; `sandbox.cleanup` binds session
state, instance and `preserve_events`. Events and reports keep the earlier model (event kinds, statuses `successful|blocked|missing|inferred`,
gaps, immutable final report, `sandbox.report` evidence). Reports carry **no verdict**, `risk.level` is `high` or `unknown` (never
"clean"), every report keeps the "quiet is not clean" warning, adds the shared-kernel warning for Sandboxie, and recommends escalating to a VM
for high risk, quiet runs and incomplete telemetry. Simulated internet does not exist; network policy is always `off`.

## 7. Remaining honest limitations

* Sandboxie-Plus is not a virtual machine: kernel/driver exploits escape it, malware can detect it. The acknowledgement setting records that you understood.
* Sentinel proves the box *configuration* by read-back, not that Sandboxie enforces it. Sandboxie's WFP enforcement (`NetworkEnableWFP`) is a global option Sentinel does not change; the device closure is the kernel-enforced part.
* Only personal-data/credential folders are closed to the box; the rest of the PC stays readable.
* Starting the engine and editing the box need administrator rights. The sample runs with admin rights dropped, but Sentinel's own launcher may be elevated.
* Telemetry coverage is partial (see §5). Registry, network and module activity are invisible.
* `windows_sandbox` is detection only. No collector, no `.wsb` generation.
* The Sandboxie settings were written from Sandboxie's documentation and Templates.ini (core 5.70.12); they were **not** exercised against a running engine in development, only against fakes. Run the setup once and a harmless canary yourself before trusting a result.
