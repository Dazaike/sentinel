# Sentinel investigation UI — frontend contract (Agent 8, pass 1 + 1b + 2)

React 19 + Vite + Tailwind 4 + shadcn (`radix-mira`, hugeicons), same toolchain as the existing dashboard. No new
dependencies. This document lists the screens, the exact `/api/v1` calls each makes and the bodies the UI sends.
Pass 1b reconciled every call with the merged backends (`docs/api/ai.md`, `intel.md`, `rules.md`, `static.md`); pass 2
added the deep analysis, sandbox and history screens (`deep.md`, `sandbox.md`, `history.md`). The UI's response
validators were checked against responses captured from `AppEnv(packages=DEFAULT_PACKAGES)` (§5).

## 1. Code layout

| Path | What |
|---|---|
| `ui/src/lib/v1/client.ts` | `V1Client` (`get`/`post`/`raw`), `v1()` app-wide instance, `readToken()` (meta `sentinel-token`), `buildUrl`. Sends `X-Token`. Refuses any URL that carries a token-like query parameter or the token value (`token_in_url_refused`); nothing is sent. |
| `ui/src/lib/v1/errors.ts` | `V1Error {code, message, status, requestId, details, reason}`, `parseErrorEnvelope`, `toV1Error`, `fieldErrors` (422 `details.errors`), `describeError`. `describeError` turns `approval_invalid` reasons, rules 409 reasons (`not_open`, `proposal_expired`, `stale_preview`, `rule_revision_changed`, `duplicate_exception`, `not_active`, `unknown_rule`) and AI 402 reasons (`insufficient_budget`, `price_unknown`) into next steps. Client-side codes: `network_error`, `http_error`, `invalid_response`, `aborted`, `token_in_url_refused`, `approval_boundary`. |
| `ui/src/lib/v1/validate.ts` | Small runtime validator. Objects keep only declared keys, so new backend fields are ignored. Renamed or mistyped fields and unknown enum values become `invalid_response` with the JSON path. |
| `ui/src/lib/v1/types.ts` | Runtime checks plus inferred TS types for every foundation, AI, intel, rules and static shape. `analysisResult()` validates `analysis.result` per kind (Verdict, ChatAnswer; legacy `ai.compare` rows load but are not interpreted). |
| `ui/src/lib/v1/api.ts` | One typed function per endpoint (§3). |
| `ui/src/lib/v1/sse.ts`, `jobs.ts` | Fetch-streaming SSE parser and `followJob`: `X-Token` + `Last-Event-ID`; falls back to `?after=` polling on a 429 stream cap, a non-SSE answer or dropped streams; seq de-dup; final `GET /jobs/:id`. |
| `ui/src/lib/v1/approvals.ts` | The approval boundary (§4). |
| `ui/src/lib/v1/present.ts` | Pure display logic: cost, tokens and time (unknown stays "unknown"); the budget/retry rule; redaction-placeholder segmentation (raw `<user>` and JSON-escaped `\u003cuser\u003e`); `aiContextDigest` (§2 Overview); intel cache state; public-indicator extraction; provider-link policy. |
| `ui/src/lib/jsx/` | **Display of bidi controls (QA-37).** `display.ts`: `showControls` replaces U+061C, U+200E/200F, U+202A–202E and U+2066–2069 with a visible `⟨U+XXXX⟩`. `jsx-runtime.ts` / `jsx-dev-runtime.ts` are React's runtime with one change: for DOM (host) elements, string children and the text attributes `title`, `aria-label`, `aria-description`, `aria-roledescription`, `aria-valuetext`, `alt` and `placeholder` go through `showControls`. Every rendered string is covered without per-view code. Selected with `jsxImportSource: "@/lib/jsx"` in `vite.config.ts`, `tsconfig.app.json` and `tsconfig.json` (bun). Never touched: component props, `value`/`defaultValue`, `href` and `download`, so copied values, approvals, digests and request bodies keep the exact text. Fast path: nothing is allocated unless a string contains a control. Radix titles, descriptions and tooltips create their DOM nodes outside this runtime, so the shadcn wrappers (`components/ui/{dialog,alert-dialog,tooltip}.tsx`) pass their children through `displayText`. `CopyValue` adds a "direction controls" label, and its Copy button says that it copies the exact value. Why: `invoice\u202Efdp.exe` would otherwise display as `invoiceexe.pdf`. |
| `ui/src/features/**` | Screens, the shared kit, and typed fixtures under `**/__fixtures__/`. Pass 2: `deep/` (DeepPanel, References, GhidraSettings, `share.ts`, `status.ts`), `sandbox/` (SandboxView, `session.tsx`, `gate.ts`), `history/` (Behavior, Timeline, Graph, History, `replay.tsx`, BaselinesView, HealthView, ServerApproval, `download.ts`, `logic.ts`), `shared/useFeatures.ts`. |
| Lazy loading | `App.tsx` loads Investigations, Settings, Audit log, Sandbox lab, Baselines & watchlists and Health & storage with `React.lazy`; the investigation drawer, the deep panel and the Behavior/Timeline/Graph/History/Replay tabs are separate chunks too. Main chunk: 387 kB (was 638 kB). |

## 2. Screens

The nav is grouped (This PC live, Scans, Investigate, Maintain); each item explains itself on hover. The Investigations,
Sandbox lab, Baselines & watchlists, Health & storage, Audit log and Settings screens use the full width; the live
Inspector is hidden there. Cross-screen navigation goes through `useAppNav()` (`features/shared/nav.tsx`, provided by
`App`): `go`, `openInvestigation`, `openSandbox(artifactId?)`, `openScan(module, line?)`, `newInvestigation(initial?)`.

### Header, Overview and Scans (shell)
- The header states in words what is going on: Status (high/medium count, or "No scans run yet"), Live monitor, Antivirus,
  Access (administrator or standard user), each with a hover explanation, plus **New investigation**.
- **Overview** opens with a status sentence and one primary scan button, then the live counters, four "Investigate" tiles (ask,
  folder, file, sandbox) and **Needs review**. A review item expands in place (`components/LineDetail.tsx`): what the rules
  said, the fields of the process/connection or the text of the finding, every file/hash/address found inside it
  (`lib/entities.ts`, pure text matching), and buttons: Investigate, open in its own screen, Ask about it, Exclude.
- **Scans**: every line of a text scan (and every row of a table scan) opens the same detail view. File paths get
  *Investigate file* (`POST /artifacts` then an `artifact` investigation) and *Run in sandbox*; hashes and addresses get
  *Look for it* / *What uses this?* (prefilled "Ask about anything" investigation); *Investigate this line* posts a `finding`
  target for any line, graded or not. Opening a finding from the Overview scrolls to and expands its line.

### Explain entry points
Explain buttons sit on Inspector processes and connections, on scan-module finding rows, and on flagged table rows in
Scans. Each calls `POST /investigations {target}` and opens the drawer.
- Targets:
  - process: `{type:"process", pid, start?}`
  - connection: `{type:"connection", pid, proto (lower-cased), la, lp, ra?, rp}`
  - finding: `{type:"finding", module, key}`
- A 404 answer opens an "item is gone" dialog.

### Investigations view and drawer
The list calls `GET /investigations?status=&target_type=&limit=50&offset=`. The drawer can be resized by pointer or
keyboard; review state and notes post `POST /investigations/:id {…, expected_revision}`. Tabs: Overview, Evidence,
Research, Static & deep, Behavior, Timeline, Graph, Rules, History, Replay & export (pass 2 tabs below).

**Overview**
- Rule severity card: deterministic flags; excluded flags are struck through.
- AI second opinion card, shown separately:
  - Source: the latest `ai.explain` analysis that has a result, from `GET /analysis?investigation_id=` (all AI kinds, newest first).
  - Shows the verdict label and confidence word, claims with evidence links, contrary evidence, unknowns, recommendations and the inert model proposal.
  - Metadata: model, provider, mode, prompt version, cached state (`cache_source_id`), usage (estimated flag, attempts), transfer (sent, redacted, approval id), `failure` and `validation.rejected`.
  - A newer failed run is listed with its `failure.code`.
- Freshness tag (`current | stale | freshness unknown`):
  - `aiContextDigest` recomputes the analysis's mode digest from the loaded evidence, exactly like `ContextBuilder.build`: current non-`ai.*`/`deep.*` rows, observation-first then `(created_at, id)`, capped at 15 (quick) or 40 (deep), then sha256 of canonical sorted `[[id, digest]]`.
  - The result is compared with `analysis.evidence_digest`; a test checks this against the captured real analysis.
- Evidence completeness: which evidence families exist and counts per trust class. No percentage.
- Ask the AI panel with two tabs: Explain and Ask (evidence-scoped chat). `initialQuestion` opens Ask prefilled (used by recommendation buttons).
- Jobs list from `GET /jobs?investigation_id=`.

**Evidence**
- Trust-class counts.
- Contradictory evidence:
  - From the verdict: `contradicts` claims and `contrary_evidence`.
  - From intel: `data.contradictions`, shown as "flagged by X; not flagged by Y".
- Unknowns: verdict unknowns plus `missing_fields`.
- Each card shows provenance, trust class, digest and supersedes links, plus a kind-specific section:
  - `observation.*`: snapshot fields as copyable text.
  - `intel.reputation`: indicator and per-provider `results[]` (status, assessment, cache freshness, error), then citations from `data.sources[]`.
  - `ai.interpretation`: verdict, confidence, summary, model/provider, locality, cited evidence and an on-demand full analysis (`GET /analysis/:id`).
- Raw JSON is escaped and capped. Cards render 50 at a time.

**AI operations** share one flow (`RunFlow`):
1. Pick provider (all enabled ones, local first, with a locality tag), model, depth and **Reasoning** (Off default, Low, Medium, High, Extra high, Max: slower and costlier, may help hard cases).
2. **Advanced: limits** (collapsed): token and cost budget. Missing fields are omitted; the server normalizes them to null.
3. **Estimate** calls `POST /analysis/estimate` with `operation` set to `explain` or `chat` + `message`, plus `reasoning`.
4. The estimate shows:
   - locality (local or cloud)
   - the reasoning level and the output-token allowance it adds
   - tokens per attempt and the worst case
   - cost (`unknown` when `price_known` is false), with the worst case
   - time, or `unknown (seconds_basis)`
   - cache hit ("nothing is sent")
   - `unavailable_fields`
   - the exact `transfer_preview`: digest, redacted flag, fields sent and redacted, verbatim text with placeholders marked, truncation note
5. Blocked, with the reason shown, when the server says `available:false` or `budget.ok:false`, when a non-local run lacks `approval_request` or `transfer_preview`, or when the run would exceed the client budget.
6. **Run** sits next to **Estimate**: it estimates first when there is no current valid estimate (younger than 5 minutes, same inputs), then starts a local run (or cache hit, label "Use cached result") immediately, or opens the review dialog for cloud runs (label "Review and send…"). Nothing cloud is ever sent without that dialog.
7. The cloud dialog shows the estimate, the full preview and the raw approval request, plus an acknowledgement checkbox. On confirm:
   - `POST /approvals` with **`estimate.approval_request` verbatim**.
   - Then explain or chat with provider, model, mode, reasoning, budget (and message) taken from that request's `params`, plus `approval_id`.
8. The job is followed with cancel. Retry needs a new estimate (and, for cloud, a new approval) and must fit the remaining budget. Estimates expire after 5 minutes or on any input change.

Every analysis and chat answer carries a collapsible **Model reasoning** section (`analysis.reasoning`): untrusted model output as escaped text, or "Not provided by this model" / "Ignored by this provider" / "Reasoning was off". The metadata shows the level used.

**Chat:** `GET /investigations/:id/chat`; `POST /investigations/:id/chat {message, provider_id, model?, mode?, reasoning?, budget?, approval_id?}`.
User text is plain text. An assistant `answer` is shown only if it validates as `{answer, evidence_refs, unknowns}`.
Evidence refs link to evidence cards, unknowns are listed, and failed or invalid answers say so.

**Research (intel)**
1. Indicators are extracted from evidence: 64-hex sha256, public IPs, host names, and intel `indicator` objects. Private addresses, paths and user data are never offered.
2. Providers come from `GET /intelligence/providers`: enabled, configured and available; `general_search` (locality `none`) is excluded.
3. **Review lookup…** calls `POST /analysis/research` without `approval_id`.
   - If only local or cached lookups apply, the job starts.
   - Otherwise the server answers 403 `approval_required` and sends nothing. The dialog shows its **`details.preview` verbatim**: requests with method, URL, host, sent value and header names; local lookups; not sent with reasons; never sent; redirects; raw JSON.
4. On confirm: `POST /approvals {action, target, params}` from those details, then the same research body with `approval_id`.
5. The 202 `research_id` loads `GET /analysis/research/:id`. Item status covers `unsupported`, `cached_status`, `cache_fallback`, `retry_after_s` and the item error. Contradictions are listed and sources load on demand. A 503 when outbound is off is shown as the server's error.

**Static (static.md)**
1. Register the file: `POST /artifacts {path}`. The path is prefilled from the snapshot or evidence `artifact_id`.
2. Run: `POST /analysis/static {artifact_id, level: basic|advanced, investigation_id}`. Disabled while the artifact is not `valid`.
3. `GET /artifacts/:id/static` (404 means not analysed yet) feeds the Overview, which shows:
   - status `completed|partial|malformed|unsupported|failed` with an explanation, `cached`, the parse `error` and an `artifact_status` warning
   - file size and entropy
   - signature status (`error` = unknown, not clean), type, signer, message and observed time, with the signature `limitations` right next to it
   - packing (suspected, confidence, reasons), with its `limitations` next to it
   - `install_time_estimate` (value, confidence, basis), with its `limitations` next to it
   - PE facts (timestamp labelled "not a build or install date"), version info and manifest as untrusted text, PDB path as text
   - indicators as plain copyable text with `scope`; sections table; anomalies; per-tool runs with findings as escaped JSON
4. Imports: `?q`, paginated, with delay-load.
5. Strings: `?q&kind&encoding`, paginated. Values are copyable text; `offset: null` shows as "recovered".
6. Capabilities: `?category`, paginated, with basis, confidence and source.

**Rules (rules.md)**
- Proposals: `GET /rule-proposals?investigation_id=` (server filter), or all.
- Each card shows:
  - the stored proposal (ledger shape, or raw JSON for unsupported predicates)
  - `rule` (description, identity, exceptable)
  - `verification` (verified, method, label, time)
  - `semantics.before/after`, validation errors, decision, limitations
- Unsupported proposals can only be rejected; expired ones lose their actions.
- Preview: `POST /rule-proposals/:id/preview` shows affected current and historical counts, plus `already_excluded`, `unverifiable` and `not_matching` per phase, example tables (affected and unverifiable), semantics, rule revision and preview expiry.
- Accept is enabled only after a preview, in a dialog with an acknowledgement:
  - `POST /approvals {action:"rules.accept", target:{proposal_id}, params:{preview_id}, confirm:true}`
  - then `POST /rule-proposals/:id/accept {approval_id, preview_id}` → `{proposal, exception}`
- Reject: `POST /rule-proposals/:id/reject {reason?}`.
- Exceptions: `GET /rule-exceptions` shows match, type and severity, effective flag, expiry, end reason and limitations. Roll back with:
  - `POST /approvals {action:"rules.rollback", target:{exception_id}, params:{}, confirm:true}`
  - then `POST /rules/:id/rollback {approval_id}` → `{exception}`
- Model suggestion: submitted only by click, with `POST /rule-proposals {proposal, source:{kind:"model", analysis_id}, investigation_id}`. The button shows "Already submitted" once a proposal with that `analysis_id` exists.
- 409 and 422 answers show the reason text and each `details.errors[]` code and message (e.g. `rule_not_exceptable` with the rule's reason).

### Settings
- **Network:** `network.outbound_enabled` switch, default off, confirm on enable.
- **AI providers:**
  - Table with locality, endpoint host (full endpoint on hover), price (or "unknown"), key state and provider `limitations`.
  - Add/edit dialog sends `POST /providers {id?, name, endpoint?, default_model, timeout_s?, max_output_tokens?, pricing:{input_per_mtok, output_per_mtok, currency:"USD"}, enabled, json_mode, api_key? | clear_api_key?}`. There is no `kind` or `locality`. Client checks match the server ranges. `notes` from the answer are shown, e.g. a key removed after an origin change.
  - Delete; Test (`ai.test` result: ok, reason, latency, models listed).
  - Models (QA-24): "Models" shows the stored list from `GET /providers/:id/models` → `{provider_id, items:[str], discovered_at|null, stale}` (no network; 50 per page, filter above 50, default model marked, "Never discovered" / "Stale (over 24 h old)"). "Discover models" is the only action that contacts the provider: `POST /providers/:id/models {}` → 202 `ai.models` job; when it finishes the stored list is re-read and the job result (models found, invalid IDs skipped, default model not listed) is shown.
- **AI usage:** `GET /usage?since=` totals and rows. Cost is "unknown" or "+ unknown" when not complete.
- **Intelligence providers:** sends-to host, state (available, configured), key requirement, cache TTL, `reason`. Configure with `POST /intelligence/providers/:id/config {enabled, api_key? | clear_api_key?}`; the key is 8–512 printable characters, checked client-side.
- **Static tools:**
  - `GET /tools` shows status (unconfigured, configured, ok, error, changed, missing, each explained), version, path, sha256 prefix, checked time, description and limitations.
  - Set or change: `POST /tools/:id/config {path}`, or `{path, rules_dir}` for YARA. The UI warns early when the file is not an `.exe` named with the tool's prefix. Remove: `{path: null}`.
  - Check version: `POST /tools/:id/test`. Server path errors show their `details.errors[0].code`.
- **Capabilities:** `GET /features`.

### Audit log
`GET /audit?category=&action=&limit=50&offset=`.

### Deep analysis (pass 2, deep.md) — in the drawer's "Static & deep" tab, below the static results
- Ghidra status from `GET /deep/tools`; Decompile posts `POST /analysis/decompile {artifact_id, investigation_id}` (disabled while the artifact is not `valid`, Ghidra is not `available`, or `/features` reports `deep.decompile` disabled, with the server's reason). The job is followed; each run status (`completed|partial|cancelled|blocked|failed`) is explained.
- Functions: `GET /artifacts/:id/functions?q&capability&limit=50&offset` (404 = no decompilation yet). The decompilation record comes from `GET /decompilations/:id` (tool, run, truncation, program, limitations).
- Function viewer: `GET /artifacts/:id/functions/:fid`. Signature, xrefs, capabilities, imports, calls/called-by (clickable when known), strings and limitations; pseudocode is escaped monospace `<pre>` text labelled "Untrusted decompiler output…". The UI never sends pseudocode anywhere and offers no copy button for it.
- Share dialog: `POST /deep/functions/share {investigation_id, artifact_id, function_ids, include_pseudocode?}`. Metadata only by default; pseudocode only for functions explicitly ticked (≤ 10, subset of the selection). The dialog shows the exact request body and, per ticked function, exactly the pseudocode the server stores (cut at 16,000 characters). No `approval_id` is ever sent; "Sending decompiled code to an AI provider" is shown as unavailable with `/features` `deep.code_transfer`'s reason.
- References: `GET /references`; register `POST /references/register {path, vendor, product, version, arch, channel, source_note?}` (arch/channel from the server enums). "Official-source retrieval is unavailable" shows `/features` `deep.reference_fetch`'s reason.
- Compare: `POST /analysis/compare {artifact_id, reference_id, investigation_id}` → job → `GET /comparisons?artifact_id=`. The comparison view shows comparability with every reason, then the text "Similarity is not a probability of maliciousness…", function metrics with an explicit denominator ("4 of 6 distinct functions (66.7%)" plus the server's `denominator_definition`), changed functions, hashes/sections/imports/exports/strings/capabilities/signature/metadata differences, security-relevant changes with their evidence, and limitations. No score or verdict.

### Settings → Deep analysis (Ghidra)
`GET /deep/tools`; set/change `POST /deep/tools/ghidra/config {path}` (client warns on characters outside `[A-Za-z0-9 _.\-\\]`; server codes shown), remove `{path: null}`, Re-check `POST /deep/tools/ghidra/test` (job; re-hashes, never executes). Status, version/release, pin digest, launcher path, reason and limitations.

### Sandbox lab (pass 2, sandbox.md)
- Status `GET /sandbox/status`: when `execution.available` is false (always, this release) an "unavailable" notice with the server's reason; containment shown as "not verified" unless the server says otherwise; network policy; simulated/public internet with reasons; duration limits; open release blockers.
- Backends `GET /sandbox/backends`: detection status ("detected, containment not verified"), isolation model (shared kernel is "not VM-equivalent"), execution blocker, telemetry coverage grid, every check and limitations.
- Preflight `POST /sandbox/preflight {backend_id, artifact_id}`: checks table (critical), result, blockers, expiry. Create session `POST /sandbox/sessions {preflight_id, duration_s, network:"off", timeout_behavior:"stop_session", investigation_id?}` is offered only for a `ready` preflight.
- Sessions `GET /sandbox/sessions?state&limit=25&offset` and `GET /sandbox/sessions/:id`: state, reason, blockers, limitations, transitions.
  - **Start is always disabled while `execution.available` is false** and shows the server's reason (`sandboxStartGate`). Only if the server ever reports execution available, the session is `awaiting_approval`, its `execution_enabled` is true and nothing is unreconciled, Start opens a confirmation that issues `sandbox.start {session_id} {duration_s, timeout_behavior}` and then `POST /sandbox/sessions/:id/start {approval_id}`.
  - Stop session: confirmation ("affects only this session's dedicated sandbox instance") → `POST /sandbox/sessions/:id/stop {}`.
  - Reconcile (interrupted sessions): `POST /sandbox/sessions/:id/reconcile {}`.
  - Clean up (separate action): approval dialog with "keep recorded events" → `POST /approvals {action:"sandbox.cleanup", target:{session_id}, params:{preserve_events}}` → `POST /sandbox/sessions/:id/cleanup {approval_id, preserve_events}`.
  - Report `GET /sandbox/sessions/:id/report`: final/provisional, executed, "Quiet ≠ clean…", interpretation, observation warning, per-category counts with coverage, highlights, coverage gaps, risk (never low/clean), escalation, limitations.
  - Events `GET /sandbox/sessions/:id/events?after&limit=50` with the `next_after` cursor (Previous/Next), coverage, gaps; fields are text.

### Behavior, Timeline, Graph, History, Replay & export tabs (pass 2, history.md + sandbox.md)
- **Behavior:** `sandbox.report` evidence of the investigation (validated as a report) plus sessions from `GET /sandbox/sessions?limit=200` whose `investigation_id` or `artifact_id` match the investigation (target or evidence artifact ids); each opens the session detail above. Empty state explains that execution is disabled and points to Sandbox lab.
- **Timeline:** `GET /investigations/:id/timeline?window_s&limit=50&offset`. Always shows "Correlation, not causation…". Time with `at_quality`, kind, summary (text), source, relation worded as "same identity" / "correlated by time (Δ s)" / "correlated (basis)", PID reuse highlighted as a different process (never merged), model/external claims tagged, recording gaps listed, evidence links to the Evidence tab.
- **Graph:** `GET /investigations/:id/graph?depth&limit` rendered as an accessible adjacency list (no SVG, no dependency): node type/label/props and each outgoing/incoming edge with type, certainty, provenance and time; truncation notice.
- **History:** `GET /investigations/:id/history`: identity, first/last seen, ended, file, versions, hash changes, PID reuse, rule events, replays, watchlist hits, limitations. FP review entry `POST /fp-reviews {investigation_id, decision, rule_id?, note?, evidence_refs?, supersedes?}` (refs must be evidence of this investigation; "never changes rules or severity").
- **Replay & export:**
  - Rules replay `POST /investigations/:id/replay {mode:"rules"}` → job → `GET /replays/:id` (per-evidence original vs replayed flags, counts, versions).
  - AI replay reuses the Explain estimate/approval flow (`POST /analysis/estimate {operation:"explain"}`; cloud: the estimate's `approval_request` verbatim) and posts `{mode:"ai", provider_id, model, ai_mode, budget, approval_id?}` taken from the approved params (`aiReplayBody`).
  - Export `POST /investigations/:id/export {format}` (md/json/html, redacted). Raw only via the explicit checkbox: the export is first posted with `include_raw:true` and no approval (403 → `details.approval_request`), the dialog shows that request verbatim, then `POST /approvals` with it and the export with `approval_id`. The result shows size/sha256/redaction; Download saves it through a `Blob` (`application/octet-stream`) and a detached `<a download>` with a sanitized filename. Exported HTML is never rendered; only a 4,000-character escaped text preview is shown.

### Baselines & watchlists (pass 2, history.md)
- Baselines `GET /baselines?status&limit=25&offset`; create draft `POST /baselines {name, scope, window_days, notes?}`; items `GET /baselines/:id/items`; approve: `POST /baselines/:id/approve {}` (403 → `approval_request`) → dialog shows it verbatim → `POST /approvals` → `POST /baselines/:id/approve {approval_id}`; compare `POST /baselines/:id/compare {window_days, investigation_id?}` → added/removed ("not observed in the window")/changed/not re-checked/stale exclusions (stale, unverifiable, not observed), sources, limitations.
- Watchlists `GET /watchlists?include_deleted&limit&offset`; add `POST /watchlists {name, kind, value, note?}` (shows `retroactive_hits`); delete (confirmation) `POST /watchlists/:id/delete {}`; hits `GET /watchlists/hits?watchlist_id&limit&offset`.

### Health & storage (pass 2, history.md)
- `GET /detectors/health`: hook state, per detector status, coverage, last data, gaps, recent runs, recorder counters.
- `GET /storage`: database/disk sizes, tables, retention and eligible rows. Clean up: default cutoff uses the response's `cleanup.approval_request` verbatim; a chosen date posts `POST /storage/cleanup {before}` without approval (403 → `approval_request`). Confirm → `POST /approvals` → `POST /storage/cleanup {approval_id, before}` (the approved cutoff).

## 3. Endpoint → function map (status after pass 2)

| Function (`lib/v1/api.ts`, `approvals.ts`) | Call | Validator | Status |
|---|---|---|---|
| `getFeatures`, `getSettings`, `setSetting` | `/features`, `/settings` | `features`, `settings`, `settingSet` | real, captured |
| investigations, evidence, jobs, audit, artifacts | foundation routes | see types | real, captured |
| `listProviders`, `saveProvider`, `deleteProvider`, `testProvider`, `discoverModels` (POST), `getProviderModels` (GET) | `/providers…` | `items(aiProvider)`, `aiProvider`, `{id, deleted}`, `accepted`, `providerModels` | real, captured; `/models` per QA-24 (lead decision, AI owner fix round 1), not captured |
| `estimateAnalysis` | `POST /analysis/estimate` | `{estimate}` (incl. `reasoning`) | real, captured (local, cloud, chat; the captured set predates `reasoning`, which defaults to off) |
| `explain`, `postChat`, `listChat` | explain/chat | `accepted`, `chatAccepted`, `paged(chatMessage)` | real, captured |
| `getAnalysis`, `listAnalyses`, `getUsage` | `/analysis/:id`, `/analysis`, `/usage` | `analysis`, `paged(analysis)`, `usage` | real, captured |
| `listIntelProviders`, `configureIntelProvider` | `/intelligence/providers…` | `items(intelProvider)`, `intelProvider` | real, captured |
| `startResearch`, `getResearch`, `getIntelSource` | `/analysis/research…`, `/intelligence/sources/:id` | `researchAccepted`, `research`, `intelSource` | real, captured (incl. 403 preview) |
| `startStatic`, `getStatic`, `listStrings`, `listImports`, `listCapabilities` | static routes | `accepted`, `staticResult`, `paged(...)` | real, captured (PE + unsupported file) |
| `listTools`, `configureTool`, `testTool` | `/tools…` | `paged(tool)`, `tool`, `accepted` | real, captured (list, get, 422 config, 503 test) |
| `listProposals`, `submitProposal`, `previewProposal`, `rejectProposal`, `listRuleExceptions` | rules routes | `paged(proposalRecord)`, `proposalRecord`, `{preview}`, `paged(ruleException)` | real, captured |
| `acceptProposal`, `rollbackException` (approvals.ts) | accept / rollback | `{proposal, exception}`, `{exception}` | real, captured |
| `issueApproval` | `POST /approvals` | `{approval}` | real, captured for all four actions |
| `listDeepTools`, `configureDeepTool`, `testDeepTool` | `/deep/tools…` | `items(deepTool)`, `deepTool`, `accepted` | real, captured (unconfigured, configured, 422 path) |
| `startDecompile`, `getDecompilation`, `listFunctions`, `getFunction`, `shareFunctions` | deep routes | `accepted`, `decompilation`, `functionsPage`, `functionDetail`, `shareResult` | real, captured (fake Ghidra; share metadata/pseudocode, 422 `not_selected`, 503 with approval) |
| `registerReference`, `listReferences`, `startCompare`, `listComparisons`, `getComparison` | references/comparisons | `reference`, `items(reference)`, `accepted`, `items(comparison)`, `comparison` | real, captured (incl. 409 `static_analysis_required`) |
| `getSandboxStatus`, `listSandboxBackends`, `createPreflight`, `createSandboxSession`, `listSandboxSessions`, `getSandboxSession`, `stopSandboxSession`, `reconcileSandboxSession`, `listSandboxEvents`, `getSandboxReport` | sandbox routes | `sandboxStatus`, `items(sandboxBackend)`, `preflightEnvelope`, `sandboxSession`, `paged(sandboxSession)`, `sandboxEventsPage`, `sandboxReportEnvelope` | real, captured (production backends with a fake probe; MockBackend lifecycle) |
| `cleanupSandboxSession`, `startSandboxSession` (approvals.ts) | cleanup / start | `sandboxSession` | cleanup real, captured; start captured as 503 (never enabled in the UI this release) |
| `getTimeline`, `getHistory`, `getGraph` | investigation history routes | `timeline`, `history`, `graph` | real, captured (process and artifact investigations) |
| `listBaselines`, `createBaseline`, `listBaselineItems`, `compareBaseline`, `approveBaseline` | `/baselines…` | `paged(baseline)`, `baseline`, `paged(baselineItem)`, `baselineComparison` | real, captured (incl. 403 `approval_request`) |
| `replayRules`, `replayAi`, `getReplay` | replay | `replayAccepted`, `replay` (+ `replayRulesComparison`, `replayRulesResult`, `replayAiComparison`) | real, captured |
| `exportInvestigation`, `exportRaw` | export | `exportResult` | real, captured (md, json, html, raw + 403) |
| `listWatchlists`, `createWatchlist`, `deleteWatchlist`, `listWatchHits`, `listFpReviews`, `createFpReview` | watchlists, fp-reviews | `paged(watchlist)`, `watchlist`, `watchHitsPage`, `paged(fpReview)`, `fpReview` | real, captured |
| `getDetectorHealth`, `getStorage`, `storageCleanup` | health, storage | `detectorHealth`, `storage`, `cleanupResult` | real, captured (incl. 403) |

Example: a response with `"rule_severity": {"level": "high", …}` is shown as
`Unexpected response — $.rule_severity.level: expected integer, got string` with the request id.

## 4. Pass-1 assumptions: confirmed or changed

| Item | Pass 1 | Pass 1b (verified against code and captured responses) |
|---|---|---|
| `ai.cloud_transfer` approval | UI built `params {provider_id, model, budget, payload_digest}` | **Changed.** UI sends `estimate.approval_request` verbatim (`params {operation, provider_id, model, mode, budget[, message \| targets]}`, strict schema; no `payload_digest`). Explain/chat/compare take provider, model, mode and budget (and message or targets) from those params, plus `approval_id`. |
| `intel.lookup` approval | UI built `{investigation_id}` + `{indicators, providers}` | **Changed.** Shape confirmed (`service.py` `_target`/`bind`), but the UI now takes `action/target/params` from the research 403 `approval_required` details and shows `details.preview` verbatim. |
| `rules.accept` / `rules.rollback` | `{proposal_id}`+`{preview_id}` / `{exception_id}`+`{}` | **Confirmed** (rules.md §2, captured accept and rollback). |
| `POST /providers` body | `kind`, nested `limits` | **Changed.** No `kind`/`locality` (422); top-level `timeout_s`, `max_output_tokens`; `json_mode`, `clear_api_key`; response `notes`. |
| AI analyses discovery | job `result_refs` | **Changed.** Uses `GET /analysis?investigation_id=` (all AI kinds). |
| `ai.*` evidence data | verdict in `data.result` | **Changed.** `data {analysis_id, status, verdict, confidence, summary, provider_id, model, locality, evidence_digest, evidence_refs}`; the full verdict is fetched from `GET /analysis/:id`. |
| Analysis freshness | bundle digest of all evidence | **Changed.** Replicates the AI context digest (mode-capped, excludes `ai.*`/`deep.*`); verified against a captured analysis. |
| Research id | result ref `research` or `job.result.research_id` | **Changed.** 202 body `research_id` (result ref `research` also confirmed). |
| Intel evidence citations | `data.sources[]`/`source_ids[]` | **Confirmed** `data.sources[]`; also renders `data.results[]` and `data.contradictions[]` (object shape). |
| Intel provider shape | ledger fields | **Changed.** Adds `locality`, `endpoint_host`, `requires_credential`, `available`, `reason`, `ttl_by_type`; `indicator_types` may include `text`. |
| Rule proposal record | `revision:int`, ledger `proposal` | **Changed.** `revision` is a digest string; `proposal` is opaque for unsupported types; adds `verification`, `rule`, `semantics`, `decision`, `type`, `limitations`. |
| Rule preview | `{current, historical, examples}` | **Changed.** Adds per-phase `already_excluded`, `unverifiable`, `not_matching`, `unverifiable_examples`; typed examples. |
| `GET /rule-exceptions` item | loose | **Changed.** Full Exception shape (`match`, `effective`, `ended_at`, `end_reason`, …), paged. |
| Static result | ledger §8 | **Changed.** Status enum `completed\|partial\|malformed\|unsupported\|failed`; adds `file`, `file_times.install_time_estimate`, packing `confidence`/`limitations`, signature details, `indicators`, `error`, `tools[]` run objects; strings `offset` may be null plus `length`/`truncated`; imports `delay_load`; capabilities paged with `source`. |
| Static tools | `{id, name, configured, available, version, status, reason}`; config `{path}` | **Changed.** Adds `path`, `sha256`, `requires_rules`, `rules_dir`, `description`, timestamps, limitations; config `{path \| null, rules_dir?}` returns the tool. |

## 5. Verification against the real backends
- A throwaway script (since deleted) drove `AppEnv(packages=DEFAULT_PACKAGES)`: static, intel, AI, rules. It used a fake OpenAI-compatible provider transport, a fake intel transport, a fake credential protector, a fake signature runner and a synthetic PE from `tests/staticanalysis/pegen.py`. It made 68 requests across every route above, including the error paths: AI 403 `approval_required`, intel 403 with preview, rules 403/409/422, static 404/422/503.
- Pass 2 used a second throwaway script (also deleted) with the same `AppEnv`, plus the backend test fakes: `tests.deep.helpers.FakeGhidra` with the artifact/reference PEs, the production sandbox backends over `tests.sandbox.test_production_gate.installed_probe()` (and the test-only MockBackend for the lifecycle), `tests.history.test_replay.RealRulesBridge` with live snapshots, and the fake AI transport. 96 responses (12 errors) across every deep, sandbox and history route, saved as `__fixtures__/captured/contract2.ts`.
- The responses were scrubbed of host-specific paths and names and saved as `ui/src/features/__fixtures__/captured/contract.ts`. `features/contract.test.ts` checks:
  - every success response against the matching client validator
  - every error answer parses into the typed envelope with an actionable reason
  - the doc examples (`__fixtures__/captured/docs-examples.ts`) also pass
- `features/pass2.test.tsx` does the same for `contract2.ts` (every success capture must have a validator), and checks: the sandbox Start gate, export download through a Blob with no HTML insertion, escaped pseudocode, the share request rules, comparison/report/timeline/graph/history rendering, and that history/sandbox approval drafts and bodies are exactly the server's `approval_request` (or the documented binder input).
- `approvals.test.ts` checks that the captured `approval_request` objects are what the UI posts.
- `present.test.ts` checks that `aiContextDigest` reproduces the captured analysis's `evidence_digest`.

## 6. Security properties (tested where marked ✓)
- Token only in `X-Token`; URLs carrying credentials are refused ✓.
- No raw HTML. Untrusted values (sample strings, provider text, model output, previews) are React text ✓.
- Only https provider pages without credentials or IP hosts become links (`noreferrer noopener`) ✓. Indicators, strings, previews and intel request URLs are text ✓.
- Approvals are requested only from a confirm handler ✓. For AI, intel and history, the server-prepared approval input is used verbatim ✓. A cloud run without an `approval_request` cannot be sent ✓. Rule accept requires a preview, a confirmation and a `rules.accept` approval ✓. Sandbox cleanup/start drafts are the documented binder inputs ✓.
- Sandbox Start stays disabled while the server reports execution unavailable, whatever the session or backend says ✓. No screen claims containment ✓.
- Pseudocode, sandbox events, timeline summaries and export previews are escaped text ✓; pseudocode is never sent by the UI and share requests never carry `approval_id` ✓.
- Exports are saved via a `Blob` (`application/octet-stream`) and `<a download>`; exported HTML is never rendered ✓.
- API keys live only in dialog state, are sent once and cleared, and are never stored in the browser.
- Fixtures live only under `**/__fixtures__/` and are absent from the production bundle (grep of `dist/` = 0).
- Bidi override, embedding, isolate and mark characters in any displayed text show as `⟨U+XXXX⟩` (QA-37; §1 `lib/jsx`); copied and sent values stay exact ✓.
- Editable inputs prefilled from evidence (Static tab "File to analyze", QA-39): the runtime never maps `value`, so the field displays `showControls(path)` and maps each edit back with `restoreControls` (`lib/jsx/display.ts`); the state and the registered path stay exact, and a "text-direction control characters" note is shown under the field. Limit: a path that literally contains marker text such as `⟨U+202E⟩` is read as the control. New screens that prefill inputs from untrusted text must do the same ✓.
- CSP (`script-src 'self'`, `style-src 'self' 'unsafe-inline'`, `img-src 'self' data:`, `font-src 'self' data:`, `connect-src 'self'`, `frame-ancestors 'none'`, `form-action 'none'`): compatible. The build has no inline script (`index.html` only loads `/assets/*.js`), no `eval`/`new Function`/workers/WebSockets/EventSource. Fonts and CSS are bundled same-origin. The favicon is a `data:` SVG, which `img-src` allows. API and SSE calls are same-origin `fetch`. React `style` props are CSSOM. No forms submit. Export downloads are a `blob:` navigation through `<a download>`, which no fetch directive governs.

## 7. Dev fixture mode
Run the `vite` dev server with `?fixtures` in the URL. The `import.meta.env.DEV` guard removes this mode from
production builds. AI, intel, rules and static endpoints are answered with the captured synthetic shapes, as are the
read-only deep, sandbox and history GET routes (from `contract2.ts`); a banner says so. Foundation calls and every
pass-2 write are forwarded through the Vite proxy; they need a real token and `SENTINEL_DEV_ORIGIN`.

## 8. Limitations
- Evidence beyond 1000 rows per investigation is not loaded (shown as "loaded the first N of M"). The AI freshness tag is then "unknown".
- Chat lists up to 200 messages; the analyses list reads the newest 50.
- Static tool runs were only captured for unconfigured tools: no real capa, FLOSS, DIE or YARA exists here. Per-tool `findings` are rendered as escaped JSON, not as typed tables.
- Behavior checks only the newest 200 sandbox sessions (the sessions route has no investigation/artifact filter); it says so when more exist.
- The graph is an adjacency list, not a drawing. Decompilation `program` details, replay `versions`, detector recorder counters and comparison `inputs`/`resources` are shown as escaped JSON.
- Sandbox Start/approval UI exists for a future release but is unreachable now; it was never exercised against an executing backend. Cleanup was captured only on a blocked production session (a no-op for production backends).
- No live browser check: rendering was verified with static markup and captured responses only. That includes the CSP check (a build/source audit, not a browser report).
- Bidi display mapping does not cover text that third-party components create from their own props (other than the wrapped Radix title, description and tooltip children); no other such sink renders server data today.
