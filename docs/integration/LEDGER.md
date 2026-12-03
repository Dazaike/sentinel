# Sentinel upgrade — integration ledger (lead-owned)

Only the lead edits this file. Agents read it; they propose changes in their handoff.

## 1. Repository facts (inspected 2026-11-25, baseline commit `884bc95` on `main`)

- **Was not a git repo.** Lead ran `git init`, added a root `.gitignore` (excludes `results/`, `tools/`, `ui.zip`, `ui/node_modules/`, `ui/dist/`, `__pycache__/`, `*.db*`) and committed the existing tree as the baseline so worktrees and reviewable diffs exist. Local only; nothing pushed. `core.autocrlf=false` locally (files stay LF).
- Backend: `server.py` (≈840 lines), Python 3.10.0 stdlib only, `ThreadingHTTPServer` on `127.0.0.1:8765` (`SENTINEL_PORT`). SQLite 3.35.5 available. **No pytest**: tests use stdlib `unittest`.
- Auth: random per-run `TOKEN`, injected into served `index.html` (`<meta name="sentinel-token" content="__TOKEN__">`), sent as `X-Token` header. GET checks Host ∈ {127.0.0.1, localhost}; POST checks Host + token. No Origin check, no body limit, no request IDs, no error shape (`{"error": "..."}` / `{"ok": false, "msg": ...}`).
- Legacy endpoints (MUST keep working unchanged): `GET /`, `/assets/*`, `/api/live`, `/api/modules`, `/api/module/<id>`, `/api/exclusions`, `/api/hash?path=`; `POST /api/exclusions`, `/api/exclusions/delete`, `/api/run/<id>`, `/api/reveal`, `/api/kill`, `/api/elevate`, `/api/shutdown`.
- Live monitoring: `live_loop` (PowerShell `modules/live.ps1` every ~3 s → `LIVE` dict under `LOCK`), `sig_loop` (Authenticode via `modules/sig.ps1` → `SIG[path]`), `status_loop` (Defender status). Process identity available as `pid` + `start` (ISO creation time from WMI).
- Detection rules (deterministic, authoritative): `assess_proc`, `assess_conn` (flags are `(sev, why)` tuples), text-module `RULES` list (section regex, line regex, sev, why) via `flag_text`, `judge_vt` (autoruns VT ratio), `staging_grade` (sigcheck), `hollows_table` (memory). **No rule IDs exist**; the `why` string is the de-facto rule identity. Severity map `SEV = {high:3, med:2, low:1, info:0}`; `level=-1` means ungraded.
- Scan modules: `MODULES` list (persistence, tasks, network, artifacts, autoruns, sigcheck, memory, msert_quick, msert_full); results persisted as `results/<id>.json`; status `idle|running|done|error`; running→error "Interrupted (server restarted)" on load.
- Exclusions: `results/exclusions.json`, kinds `process|ip|host|port|finding`; match by exact path/name, ip, host (incl. `*.` wildcard), port, or (module, finding text/row key). Excluded items stay visible, ungraded, original flags in `excludedFlags`.
- Pre-existing outbound traffic (not introduced by this upgrade; must not be expanded): reverse DNS of public remote IPs (`resolve`), msert.exe download from go.microsoft.com, autorunsc `-vt` VirusTotal hash lookups (only when the user runs the autoruns module).
- Frontend: `ui/` React 19 + Vite 8 + Tailwind 4 + shadcn (style `radix-mira`, hugeicons), TypeScript 7 (`tsc -b`), lint `oxlint`, package manager bun (`bun.lock`). No frontend tests exist. Baseline: `tsc -b` passes; `oxlint` 5 warnings, 0 errors. `server.py` serves `ui/dist/index.html` (fallback root `index.html`, legacy single-file dashboard).
- Baseline tests: **none existed.** Agent 1 adds legacy-compat tests.

## 2. Package layout and ownership (frozen)

| Path | Owner | Notes |
|---|---|---|
| `server.py` | **Lead** | Agents never edit. Agent 1 may include a minimal hook *patch* in its branch for lead review (Wave 0 only). Agent 5 delivers hook functions + notes. |
| `sentinel/__init__.py`, `sentinel/app.py` (composition root: package list, migration ordering, route registration, legacy bridge wiring) | **Lead** (Agent 1 drafts in Wave 0) | Feature agents do NOT edit; their tests build the app with an explicit package list. |
| `sentinel/foundation/**` | Agent 1 | db, migrations runner, schema validator, router/http, errors, jobs, approvals, policy, audit, artifacts, evidence/investigations repos, settings, credentials (DPAPI), redaction, outbound transport, feature flags, legacy bridge interface |
| `sentinel/ai/**` | Agent 2 | providers, context builder, verdict validation, estimate, cache, chat, compare |
| `sentinel/intel/**` | Agent 3 | intel providers, research service, source store, cache |
| `sentinel/staticanalysis/**` | Agent 4 | PE parser worker, strings, capabilities, signature observation, optional tool adapters |
| `sentinel/rules/**` | Agent 5 | rule catalog adapter, proposals, previews, exceptions, rollback |
| `sentinel/deep/**` | Agent 6 | Ghidra adapter, functions, references, comparison |
| `sentinel/sandbox/**` | Agent 7 | backends, preflight, sessions, telemetry, reports |
| `sentinel/history/**` | Agent 9 | timeline, baselines, graph, watchlists, replay, export |
| `sentinel/triage/**`, `tests/triage/**`, `docs/api/triage.md` | triage slice | `search` and `folder` investigations (open-ended questions, folder analysis); migration 800 also widens the foundation `target_type` CHECK; see `docs/api/triage.md` |
| `tests/__init__.py`, `tests/support/**` | Agent 1 | shared fixtures: temp DB, fake legacy bridge, fake outbound transport, in-process test client |
| `tests/<pkg>/**` | owner of `<pkg>` | `tests/legacy/**` = Agent 1 |
| `ui/src/features/**`, `ui/src/lib/v1/**`, Explain hooks in `ui/src/components/Inspector.tsx` and views, root nav/composition (`App.tsx`, `Chrome.tsx`, `View` type in `lib/types.ts`) | Agent 8 | Root composition **delegated to Agent 8** by lead (single frontend owner). No backend edits. |
| `ui/package.json`, `bun.lock` | **Lead** | Agent 8 proposes deps in handoff; no new deps without lead approval. |
| `docs/handoffs/AGENT_NN_<NAME>.md` | each agent | required handoff |
| `docs/api/<pkg>.md` | each agent | published interface doc for its package |
| `docs/integration/**`, `SENTINEL_IMPLEMENTATION_REPORT.md` | Lead | |
| `SENTINEL_QA_SECURITY_REPORT.md` | Agent 10 | |

## 3. Migration version ranges (frozen)

Each package exposes `MIGRATIONS = [(version:int, name:str, sql:str), ...]` in `sentinel/<pkg>/migrations.py`. Runner applies all registered migrations in ascending version order, each in its own transaction, recorded in `schema_migrations`. Foreign keys may reference foundation tables only.

foundation 1–99 · ai 100–199 · intel 200–299 · staticanalysis 300–399 · rules 400–499 · deep 500–599 · sandbox 600–699 · history 700–799 · triage 800–899 · lan 1100–1199.

## 4. Composition contract (frozen; Agent 1 implements the mechanism)

Every feature package `sentinel/<pkg>/__init__.py` exposes:

```python
MIGRATIONS = [...]                      # re-exported from .migrations
def init(ctx) -> None                   # build services, store on ctx.services["<pkg>"]; MUST NOT do I/O beyond local DB, MUST NOT start network
def register(router, ctx) -> None       # add /api/v1 routes
def features(ctx) -> dict[str, dict]    # {"<flag>": {"available": bool, "enabled": bool, "reason": str}}
```

`sentinel.app.build_app(config, packages=[...]) -> App`; `App.handle(handler) -> bool` is called by `server.py` for any path starting `/api/v1/`. If building the app fails, legacy server keeps running and `/api/v1/*` returns typed 503 `v1_unavailable`. Core monitoring never depends on v1.

`ctx` (`AppContext`) attributes (names may be refined by Agent 1, then frozen in `docs/api/foundation.md`): `config`, `db`, `settings`, `jobs`, `approvals`, `policy`, `audit`, `artifacts`, `evidence`, `investigations`, `analyses`, `outbound`, `credentials`, `redactor`, `features`, `legacy` (LegacyBridge), `services` (dict for feature services), `clock`.

`LegacyBridge` (read-only adapter onto server.py state; server.py supplies callables; tests use `FakeLegacyBridge`): `live_snapshot()`, `module_ids()`, `module_detail(mid)`, `exclusions()`, `rules_source()` (returns the RULES list + function refs needed for catalog/replay), `server_info()`.

## 5. API conventions (frozen)

- Prefix `/api/v1`. Methods GET and POST only (actions are POST sub-resources).
- Auth: `X-Token` header (existing) or `Authorization: Bearer <token>`. Never in URL. Host must be `127.0.0.1:<port>`/`localhost:<port>`; if `Origin` present it must equal `http://127.0.0.1:<port>` or `http://localhost:<port>` (dev origin only via `SENTINEL_DEV_ORIGIN` env); `Sec-Fetch-Site: cross-site` rejected. POST requires `Content-Type: application/json`, `Content-Length` ≤ route cap (default 64 KiB), body must be a JSON object validated against the route schema.
- Every response carries `X-Request-Id`. Errors: `{"error": {"code": "snake_case", "message": "safe text", "request_id": "...", "details": {...}}}` with codes incl. `unauthorized`, `forbidden_origin`, `bad_host`, `not_found`, `validation_failed`, `payload_too_large`, `unsupported_media_type`, `conflict`, `approval_required`, `approval_invalid`, `artifact_changed`, `feature_unavailable`, `rate_limited`, `budget_exceeded`, `v1_unavailable`, `internal`.
- Every result object: `schema_version`, `id` (stable, prefixed e.g. `inv_…`, `ev_…`, `job_…`, `art_…`, `apv_…`, `an_…`), `status` where applicable, UTC ISO-8601 `…Z` timestamps, `limitations: [str]`, `provenance: {source, tool, tool_version, collected_at}` where applicable.
- Lists: `{"items": [...], "page": {"limit": n, "offset": n, "total": n|null}}`; `?limit=` (max 200) `&offset=`.
- Long work: `202 {"job": Job, "estimate": {...}|null}`.
- Approvals: `POST /api/v1/approvals {action, target, params, confirm: true}` → server computes the binding (exact artifact/evidence digest, config/rule revision, scope, destination, budget, expiry ≤ 5 min default) via the action's registered binder and returns `{approval: {id, action, binding_digest, preview, expires_at}}`. Feature endpoints receive `approval_id`, recompute the binding, and consume atomically (single use; stale/changed/replayed/wrong-scope → `approval_invalid`). Approvals are bound to the server-run session (token digest), so they die on restart. Only the HTTP approvals route issues approvals; model output and job code never issue or consume them.

## 6. Evidence vocabulary (frozen)

`trust_class`: `machine_observation` | `external_claim` | `model_interpretation` | `user_assertion`.

`kind`: `observation.process`, `observation.connection`, `observation.finding`, `observation.artifact` (Agent 1 snapshots) · `intel.reputation`, `intel.research` (Agent 3) · `static.summary`, `static.capabilities`, `static.signature` (Agent 4) · `ai.interpretation` (Agent 2) · `rules.decision` (Agent 5) · `deep.functions`, `deep.comparison` (Agent 6) · `sandbox.report` (Agent 7) · `history.baseline_diff`, `history.correlation` (Agent 9).

Evidence is immutable (no UPDATE of data); corrections create a new row with `supersedes`. `digest = sha256(canonical JSON of data)`.

## 7. Action policy names (frozen; owners register binders)

`ai.analyze_local` (no approval), `ai.cloud_transfer` (approval: redacted payload digest + provider/model + budget), `ai.binary_transfer` (approval; disabled by default), `intel.lookup` (approval: indicator set digest + providers), `intel.binary_upload` (**disabled**, no binder), `static.tool_run` (no approval; fixed local tools), `rules.accept`, `rules.rollback` (approval: proposal revision + preview id + rule revision), `deep.decompile` (no approval, local), `deep.code_transfer` (approval, exact selected functions digest), `deep.reference_fetch` (approval; official sources only), `sandbox.start`, `sandbox.cleanup` (approval; start disabled unless containment verified), `history.baseline_approve`, `history.storage_cleanup` (approval; added Wave 2), `history.export_raw` (approval), `lan.vendor_lookup` (approval: sorted OUI list digest; destination api.macvendors.com; budget = OUI count).

## 8. Wave 1 endpoint shapes (frozen for parallel work; owners may add fields, never rename/remove)

AI (Agent 2):
- `GET /providers` → items `{id, name, kind:"openai_compatible", locality:"local"|"cloud", endpoint_host, enabled, has_credential, default_model, models:[str]|null, pricing:{input_per_mtok:number|null, output_per_mtok:number|null, currency:"USD"}, limits:{timeout_s, max_output_tokens}}`; `POST /providers` (create/update; body may carry `api_key`, never returned); `POST /providers/:id/delete`; `GET /providers/:id/models` → 202 job (user-initiated discovery); `POST /providers/:id/test` → 202 job.
- `POST /analysis/estimate {investigation_id, provider_id, model, mode:"quick"|"deep"}` → `{estimate:{input_tokens, output_tokens, cost:number|null, price_known:bool, currency, seconds:number|null, locality, requires_approval:bool, approval_action:str|null, transfer_preview:{payload_digest, fields_sent:[str], fields_redacted:[str], preview_text}}}`.
- `POST /analysis/explain {investigation_id, provider_id, model, approval_id?, budget:{max_cost?, max_tokens?}}` → 202 job; job `result_refs:[{kind:"analysis", id}]`.
- `GET /analysis/:id` → Analysis `{id, investigation_id, kind:"ai.explain"|"ai.chat"|..., evidence_digest, provider_id, model, prompt_version, schema_version, config_digest, cached:bool, usage:{input_tokens, output_tokens, cost, price_known}, result:Verdict|null, status, limitations, created_at}`.
- Verdict `{verdict: likely_legitimate|expected_but_risky|potentially_unwanted|suspicious|likely_malicious|inconclusive, confidence: low|medium|high, summary, claims:[{text, stance: supports|contradicts|context, evidence_refs:[ev_id]}], contrary_evidence:[{text, evidence_refs}], unknowns:[str], recommendations:[{text, kind: investigate|monitor|remove_manually|no_action|collect_more}], proposal: Proposal|null}`.
- `POST /investigations/:id/chat {message, provider_id, model, approval_id?}` → 202 job; `GET /investigations/:id/chat` → messages. `POST /analysis/compare-models {investigation_id, targets:[{provider_id, model}], approval_id?}` → 202 job → `{analyses:[id], agreement:bool, disagreements:[...]}`. `GET /usage`.

Proposal (shared by Agents 2/5/8): `{type: "rule_exception"|"severity_adjustment", rule_id, match:{sha256 (required), path?, signer?}, new_severity? (severity_adjustment only), expires_in_days (1–90), rationale, evidence_refs:[ev_id]}`. Agent 2 validates structure only; Agent 5 is authoritative.

Intel (Agent 3):
- `GET /intelligence/providers` → items `{id, name, indicator_types:[sha256|domain|ip|url], configured, has_credential, enabled, ttl_s, terms_note}`; `POST /intelligence/providers/:id/config {enabled, api_key?}`.
- `POST /analysis/research {investigation_id?, indicators:[{type, value}], providers:[id], force_refresh:bool, approval_id}` → 202 job → research id. `GET /analysis/research/:id` → `{id, status, items:[{indicator, provider, status: ok|not_found|rate_limited|unconfigured|error|cached|stale, fetched_at, expires_at, stale, summary:{...}, source_ids:[src_id]}], contradictions:[...], limitations}`. `GET /intelligence/sources/:id` → `{id, provider, url, title, retrieved_at, published_at, excerpt, digest, trust_class, evidence_refs}`. `GET /intelligence/cache`.

Static (Agent 4):
- `POST /artifacts {path}` (Agent 1) → Artifact. `POST /analysis/static {artifact_id, level:"basic"|"advanced", investigation_id?}` → 202 job.
- `GET /artifacts/:id/static` → `{artifact_id, sha256, level, status, format, pe:{machine, arch, timestamp, subsystem, is_dll, entry_point, image_base, sections:[{name, virtual_size, raw_size, entropy, characteristics:[str]}], import_count, export_count, overlay_size, resources:{count, types:[str]}}|null, signature:{status: valid|invalid|unsigned|unverified|error, signer, limitations}, packing:{suspected:bool, reasons:[str]}, tools:[{id, version, status}], limitations, created_at}`.
- `GET /artifacts/:id/strings?offset&limit&q&kind` → paginated `{offset, encoding, kind: url|ip|domain|path|registry|plain, value}`; `GET /artifacts/:id/imports` paginated `{dll, name|ordinal}`; `GET /artifacts/:id/capabilities` → items `{id, category, name, basis: imported|referenced|inferred|observed, confidence: low|medium|high, evidence:[{type, value}], description}`.
- `GET /tools` → items `{id, name, configured, available, version, status, reason}`; `POST /tools/:id/config {path}`; `POST /tools/:id/test` → 202 job.

Rules (Agent 5):
- `GET /rules` → `{revision, items:[{id, scope: live_process|live_connection|module_text|module_table, module?, severity, description, source}]}`.
- `GET /rule-proposals`; `POST /rule-proposals {proposal, source:{kind: user|model, analysis_id?}}` → Proposal record `{id, revision, status: pending|previewed|accepted|rejected|expired|rolled_back|unsupported, proposal, validation:{ok, errors:[{code, message}]}, created_at, expires_at}` (invalid → 422 with errors).
- `POST /rule-proposals/:id/preview` → `{preview:{id, proposal_revision, rule_revision, affected:{current:int, historical:int, examples:[...]}, semantics:{before, after}, limitations, expires_at}}`.
- `POST /rule-proposals/:id/accept {approval_id, preview_id}`, `POST /rule-proposals/:id/reject {reason}`, `POST /rules/:id/rollback {approval_id}` (`:id` = exception id), `GET /rule-exceptions`.

## 8b. Wave 2 endpoint shapes (frozen for Wave 2; owners may add fields, never rename/remove)

Deep analysis (Agent 6, `sentinel/deep`, migrations 500–599). Tool health lives under `/deep/tools` (Agent 4 owns `/tools`).
- `GET /deep/tools` → items `{id:"ghidra", name, configured, available, version, status, reason}`; `POST /deep/tools/:id/config {path}` (Ghidra install dir or `analyzeHeadless.bat`; verified, hash recorded, rechecked); `POST /deep/tools/:id/test` → 202 job.
- `POST /analysis/decompile {artifact_id, investigation_id?, max_functions?}` → 202 job (heavy) → decompilation id. Requires `/analysis/static` contract (Agent 4) for format checks.
- `GET /artifacts/:id/functions?offset&limit&q` → paginated `{id, name, address, size, is_thunk, xrefs_in, xrefs_out, capability_links:[str], has_pseudocode}`; `GET /artifacts/:id/functions/:function_id` → function + `{pseudocode (untrusted text) | null, calls:[], called_by:[], strings:[], limitations}`.
- `POST /references/register {path, vendor, product, version, arch, channel, source_note}` → Reference `{id, artifact_id, sha256, provenance:{...}, signature, registered_at}`; `GET /references`. Optional official-source retrieval stays **disabled** unless implemented with approval `deep.reference_fetch` and tested; manual registration is the default.
- `POST /analysis/compare {artifact_id, reference_id, investigation_id?}` → 202 job → comparison id; `GET /comparisons/:id` → `{id, artifact_id, reference_id, comparability: high|medium|low|none, reasons:[str], metrics:{sections, imports, exports, strings, resources, capabilities, functions:{matched, artifact_total, reference_total, denominator, similarity:number|null}}, security_relevant_changes:[{kind, description, evidence:[...]}], limitations, created_at}`. Similarity is never a maliciousness probability.
- Evidence: `deep.functions`, `deep.comparison`. Pseudocode is stored locally under the key `pseudocode`; it is never part of evidence `data` unless the user selected functions via `POST /deep/functions/share {investigation_id, artifact_id, function_ids, approval_id?}`. AI context strips `deep.*` today (Agent 2); cloud transfer of code would need `deep.code_transfer` approval and an AI change — out of scope for this release unless both sides are tested.
- Deep additions accepted by lead: `GET /decompilations/:id`, `GET /references/:id`, `GET /comparisons`, `include_pseudocode` on `POST /deep/functions/share`, `capability` filter on function search. `deep.code_transfer` and `deep.reference_fetch` are disabled at package init (no binders). No .NET adapter (`deep.dotnet` unavailable).

Sandbox (Agent 7, `sentinel/sandbox`, migrations 600–699). **Execution is live for Sandboxie-Plus** (one dedicated box `SentinelLab`, network off, never as administrator), gated at run time by `service.gate()`: installed, engine running, box configuration read back and equal to the locked-down spec, the `sandbox.shared_kernel_ack` setting accepted, and the `sandbox.start` policy enabled. Sentinel verifies configuration; it does not claim VM-grade isolation (shared host kernel). Windows Sandbox is detection-only. Full contract: `docs/api/sandbox.md`.
- `GET /sandbox/backends` → items `{id, name, installed:bool, version|null, status: unavailable|detected_unverified|verified, execution_enabled:false, checks:[{id, status: pass|fail|unknown, detail}], limitations:[str]}`.
- `POST /sandbox/preflight {backend_id, artifact_id}` → `{preflight:{id, backend_id, artifact_id, artifact_sha256, config_digest, checks:[...], result: blocked|ready, blockers:[str], expires_at}}` (unknown critical check ⇒ blocked).
- `POST /sandbox/sessions {preflight_id, duration_s, network:"off"}` → Session `{id, state: prepared|awaiting_approval|running|stopping|stopped|timed_out|failed|interrupted|cleanup_pending|cleaned|blocked, backend_id, artifact_sha256, config_digest, duration_s, network:"off", created_at, ...}`; `GET /sandbox/sessions`, `GET /sandbox/sessions/:id`.
- `POST /sandbox/sessions/:id/start {approval_id}` (approval `sandbox.start` binds sample hash, backend/config digest, session, duration, timeout behavior); any unmet gate step → 409/503 with the plain reason and a `fix` hint, and nothing runs. `POST /:id/stop` (dedicated session only), `POST /:id/cleanup {approval_id}` (`sandbox.cleanup`), `GET /sandbox/sessions/:id/events?after=`, `GET /sandbox/sessions/:id/report`. Setup (user click + `sandbox.setup` approval): `POST /sandbox/setup/start-services`, `POST /sandbox/setup/prepare-box`.
- Evidence: `sandbox.report` with explicit coverage gaps; "quiet" is never "clean".
- Sandbox additions accepted by lead: routes `GET /sandbox/status`, `GET /sandbox/preflight/:id`, `POST /sandbox/sessions/:id/reconcile`; session state `starting`. Cleanup of `blocked` sessions (no backend call, finalizes report) accepted. `sandbox.start` is enabled in `DEFAULT_ACTIONS`; `sandbox.setup` added. `App.close()` now closes package services exposing `close()`.

History & correlation (Agent 9, `sentinel/history`, migrations 700–799).
- `GET /investigations/:id/timeline?offset&limit` → `{items:[{id, at, at_quality: observed|collected|estimated|missing, kind, source, summary, evidence_ref, process:{pid, created}|null, relation: same_identity|temporal|null}], gaps:[{from, to, reason}], page}`.
- `GET /investigations/:id/history` → `{identity, first_seen, last_seen, versions:[...], hash_changes:[...], rule_events:[...], fp_reviews:[...], replays:[...]}`.
- `GET /investigations/:id/graph?depth&limit` → `{nodes:[{id, type, label, props}], edges:[{id, from, to, type, provenance, observed_at, certainty: observed|inferred}], truncated}`.
- `GET /baselines`, `POST /baselines {name, scope:[...]}` (draft from current observations, nothing trusted), `POST /baselines/:id/approve {approval_id}` (`history.baseline_approve`), `POST /baselines/:id/compare` → `{added, removed, changed, stale_exclusions, limitations}`.
- `POST /investigations/:id/replay {mode: rules|ai, provider_id?, model?, approval_id?}` → 202 job; never executes anything; original results preserved.
- `POST /investigations/:id/export {format: md|json|html, include_raw:false, approval_id?}` → 200 file payload `{filename, media_type, content}` (raw inclusion requires `history.export_raw` approval). No scripts or external resources in HTML.
- Watchlists `GET/POST /watchlists`, `POST /watchlists/:id/delete`, `GET /watchlists/hits`; `GET /detectors/health`; FP journal `GET/POST /fp-reviews`; `GET /storage`, `POST /storage/cleanup {approval_id}`.
- Live observation recording: Agent 9 delivers a hook (like D8) the lead wires into `live_loop` — bounded, throttled, non-blocking (queue + worker), no network.
- History additions accepted: `GET /baselines/:id`, `GET /baselines/:id/items`, `GET /replays/:id`. Lead applied the history `server.py` patch (`record_live`, `record_live_error`, `record_module`) and replaced the source-text patch test with `tests/integration/test_history_server_wiring.py` (one real `live_loop` iteration with a faked collector).

## 9. Worktrees

| Agent | Branch | Worktree | Base |
|---|---|---|---|
| 1 Foundation | `agent/01-foundation` | `<worktrees>/a01` | `35cb87b` (merged ff → `b079f33`) |
| 2 AI explain | `agent/02-ai` | `<worktrees>/a02` | Wave 1 base |
| 3 Intelligence | `agent/03-intel` | `<worktrees>/a03` | Wave 1 base |
| 4 Static analysis | `agent/04-static` | `<worktrees>/a04` | Wave 1 base |
| 5 Rule proposals | `agent/05-rules` | `<worktrees>/a05` | Wave 1 base |
| 8 Frontend | `agent/08-frontend` | `<worktrees>/a08` (`ui/node_modules` is a junction to the main tree's install; do not `bun install`/add deps) | Wave 1 base |

**Wave 1 base** = the `main` commit titled `lead: freeze foundation contract for Wave 1` (see `git log`). Foundation interfaces are frozen in `docs/api/foundation.md`; changes go through the lead.

| 7 Sandbox | `agent/07-sandbox` | `<worktrees>/a07` | `35ac244` (intel+AI+rules merged; static/frontend pending) |
| 9 History | `agent/09-history` | `<worktrees>/a09` | `35ac244` |
| 6 Deep analysis | `agent/06-deep` | `<worktrees>/a06` | `50d574f` (static merged) |

Deviation (lead): Agents 7 and 9 started before static analysis and the frontend finished merging, because neither depends on them (they consume static evidence only as generic evidence rows). Agent 6 (deep) waits for the static merge.

| 10 QA | `agent/10-qa` | `<worktrees>/a10` | `5dd3015` (all backends integrated; frontend pass 2 pending) |

QA phase 1 (backend/integration) runs in parallel with frontend pass 2; phase 2 (UI audit) starts after the frontend merge.

### Fix round 1 (after QA phase 1, `e80b388`)

QA phase 1 report merged (`624560e`): 0 critical, 0 high, 9 medium, 25 low. Finding tests `tests/qa/test_*::test_finding_*` fail until fixed. Fix worktrees branch from `e80b388`; each acts for the original owner:
`fix/01-foundation` (f01: QA-02/03/10f/11/12/13/16/17/19/20/21f/22/23/28f; lead authorized `sentinel/app.py` edits for QA-11), `fix/02-ai` (f02: QA-15/21/24/29), `fix/03-intel` (f03: QA-04/05/27), `fix/04-static` (f04: QA-01/31/32/33/35 + QA-34 for deep), `fix/05-rules` (f05: QA-06/08/09/25/26 + high-severity rules not exceptable), `fix/09-history` (f09: QA-10h/18/28h/30). Lead: QA-14 (`63304bc`).
- D9 (QA-24) A GET never causes egress. Model discovery is `POST /providers/:id/models` (202 job, user action, outbound toggle + key, no evidence sent → no approval, audited); `GET /providers/:id/models` returns the stored list.

### Fix round 2 (after QA phase 3, `4d467dd`)

QA phase 3: 34 of 37 earlier findings verified fixed, 3 partly fixed (leftovers refiled), 14 new (QA-39..52: 3 medium QA-41/47/52, 11 low). To save usage, owners are grouped into three fix sessions: `fix/01-foundation-r2` (g01: QA-40/41/42/43), `fix/02-03-ai-intel-r2` (g23: QA-44/45/46 AI, QA-47/48/49 intel), `fix/05-09-rules-history-r2` (g59: QA-51/52 rules, QA-50 history, QA-39 frontend).
QA-53 (lead-filed, medium: quadratic redaction) fixed by Agent 1 in the same round. QA phase 4 (`e666c3a`, merged `a30e5f4`): QA-39..QA-53 verified fixed; no open findings; two lows noted without tests. Final `main`: 839 Python tests OK, 309 bun tests pass, `ui/dist` rebuilt.
## 9b. Foundation freeze notes (Wave 0 review)

- Reviewed: HTTP checks, approvals (atomic consume, session-bound), outbound (pinning, redirect re-validation, HTTPS-only public), artifacts, composition root, server.py hook (additive, 34 lines). 124 tests green at merge.
- Lead added `LegacyBridge.module_raw(mid)` (raw scan result incl. excluded flags/rows) for rules dry-run and history.
- `sentinel/app.py` is now lead-owned. Feature tests use `tests.support.AppEnv(packages=[<your package module>])`; do not edit `DEFAULT_PACKAGES`.
- Wave 1 merges: intel (`f332e68`) merged first. Ledger §8 intel item status gains `unsupported` (general search). Lead hardened foundation outbound after Agent 3's report: cross-host redirects keep only Accept/Accept-Language/User-Agent and never re-send a body.

## 10. Decisions log

- D1 Stdlib `unittest`; run `python -m unittest discover -s tests -t . -v` from the worktree root.
- D2 DB at `<data_dir>/sentinel.db`, `data_dir` = env `SENTINEL_DATA_DIR` or `results/`. Tests ALWAYS use temp dirs; they must never touch the real `results/` (patch `server.EXCL_FILE`/`server.RESULTS` when importing server.py).
- D3 Tests must never call legacy `/api/run/*`, `/api/kill`, `/api/elevate`, `/api/shutdown`, `/api/reveal`, never start `live_loop`/`sig_loop`/`status_loop`, never open sockets to anything but an in-process loopback test server, never make real outbound calls.
- D4 Secrets via Windows DPAPI (CryptProtectData, current-user scope) stored as ciphertext in SQLite; if DPAPI unavailable the credential feature reports unavailable. Never plaintext, never logged, never returned by the API.
- D5 Safe outbound transport is foundation-owned (both AI and intel need it in parallel): HTTPS-only for public destinations, DNS resolution with all-address validation and IP pinning (anti-rebinding), manual redirect handling with re-validation, response/time caps, audit every request. A separate `configured_local` policy permits loopback HTTP **only** for a user-configured local AI provider. Global setting `network.outbound_enabled` gates everything.
- D6 `network.outbound_enabled` defaults to **false**. Every user-initiated *public* outbound job fails with `feature_unavailable` until the user enables it (`POST /api/v1/settings`); UI must expose the toggle and explain it. No other code path may change it. Loopback requests to a user-registered local AI endpoint (`policy="configured_local"`) are not internet egress and are not gated by it; they can never redirect off-host, and Sentinel's own port is refused.
- D7 Credentials enter only through the owning feature's config endpoint (`POST /providers` `api_key`, `POST /intelligence/providers/:id/config` `api_key`) → `ctx.credentials.set(name, secret)`; names `ai.provider.<id>` and `intel.provider.<id>`. Never returned, never logged; responses expose `has_credential` only. If DPAPI is unavailable, those endpoints reject keys with `feature_unavailable`.
- D8 Rule exceptions must take effect in the legacy grading path without changing legacy detection: Agent 5 delivers pure hook functions; the lead wires them into `server.py` (`live_loop` after `assess_*`, and `module_detail`). Suppressed flags stay visible (like `excludedFlags`).
