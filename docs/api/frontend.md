# Sentinel investigation UI — frontend contract (Agent 8, pass 1 + 1b)

React 19 + Vite + Tailwind 4 + shadcn (`radix-mira`, hugeicons), same toolchain as the existing dashboard. No new
dependencies. This document lists the screens, the exact `/api/v1` calls each makes and the bodies the UI sends.
Pass 1b reconciled every call with the merged backends (`docs/api/ai.md`, `intel.md`, `rules.md`, `static.md`). The
UI's response validators were checked against responses captured from `AppEnv(packages=DEFAULT_PACKAGES)` (§5).

## 1. Code layout

| Path | What |
|---|---|
| `ui/src/lib/v1/client.ts` | `V1Client` (`get`/`post`/`raw`), `v1()` app-wide instance, `readToken()` (meta `sentinel-token`), `buildUrl`. Sends `X-Token`. Refuses any URL that carries a token-like query parameter or the token value (`token_in_url_refused`); nothing is sent. |
| `ui/src/lib/v1/errors.ts` | `V1Error {code, message, status, requestId, details, reason}`, `parseErrorEnvelope`, `toV1Error`, `fieldErrors` (422 `details.errors`), `describeError`. `describeError` turns `approval_invalid` reasons, rules 409 reasons (`not_open`, `proposal_expired`, `stale_preview`, `rule_revision_changed`, `duplicate_exception`, `not_active`, `unknown_rule`) and AI 402 reasons (`insufficient_budget`, `price_unknown`) into next steps. Client-side codes: `network_error`, `http_error`, `invalid_response`, `aborted`, `token_in_url_refused`, `approval_boundary`. |
| `ui/src/lib/v1/validate.ts` | Small runtime validator. Objects keep only declared keys, so new backend fields are ignored. Renamed or mistyped fields and unknown enum values become `invalid_response` with the JSON path. |
| `ui/src/lib/v1/types.ts` | Runtime checks plus inferred TS types for every foundation, AI, intel, rules and static shape. `analysisResult()` validates `analysis.result` per kind (Verdict, ChatAnswer, CompareSummary). |
| `ui/src/lib/v1/api.ts` | One typed function per endpoint (§3). |
| `ui/src/lib/v1/sse.ts`, `jobs.ts` | Fetch-streaming SSE parser and `followJob`: `X-Token` + `Last-Event-ID`; falls back to `?after=` polling on a 429 stream cap, a non-SSE answer or dropped streams; seq de-dup; final `GET /jobs/:id`. |
| `ui/src/lib/v1/approvals.ts` | The approval boundary (§4). |
| `ui/src/lib/v1/present.ts` | Pure display logic: cost, tokens and time (unknown stays "unknown"); the budget/retry rule; redaction-placeholder segmentation (raw `<user>` and JSON-escaped `\u003cuser\u003e`); `aiContextDigest` (§2 Overview); intel cache state; public-indicator extraction; provider-link policy. |
| `ui/src/features/**` | Screens, the shared kit, and typed fixtures under `**/__fixtures__/`. |

## 2. Screens

The nav has Investigations, Audit log and Settings below Exclusions. These three use the full width; the live
Inspector is hidden there. Existing views and the Inspector are unchanged apart from the Explain buttons.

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
Research, Static, Rules, plus Behavior, Timeline and History, which are disabled with "Available after advanced
analysis integration."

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
- Ask the AI panel with three tabs: Explain, Ask about the evidence (chat), Compare models.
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
1. Local-only by default. Pick provider, model and depth.
2. Token and cost budget. Missing fields are omitted; the server normalizes them to null.
3. **Estimate** calls `POST /analysis/estimate` with `operation` set to:
   - `explain`
   - `chat` + `message`
   - `compare` + `targets` (no `provider_id`)
4. The estimate shows:
   - locality (local, cloud or mixed)
   - tokens per attempt and the worst case
   - cost (`unknown` when `price_known` is false), with the worst case
   - time, or `unknown (seconds_basis)`
   - cache hit ("nothing is sent")
   - `unavailable_fields`
   - the exact `transfer_preview`: digest, redacted flag, fields sent and redacted, verbatim text with placeholders marked, truncation note
5. Blocked, with the reason shown, when the server says `available:false` or `budget.ok:false`, when a non-local run lacks `approval_request` or `transfer_preview`, or when the run would exceed the client budget.
6. Local runs (or cache hits): **Run locally** / **Use cached result**, with no approval.
7. Cloud runs: **Review and send…** opens a dialog with the estimate, the full preview and the raw approval request, plus an acknowledgement checkbox. On confirm:
   - `POST /approvals` with **`estimate.approval_request` verbatim**.
   - Then explain, chat or compare with provider, model, mode, budget (and message or targets) taken from that request's `params`, plus `approval_id`.
8. The job is followed with cancel. Retry needs a new estimate (and, for cloud, a new approval) and must fit the remaining budget. Estimates expire after 5 minutes or on any input change.

**Chat:** `GET /investigations/:id/chat`; `POST /investigations/:id/chat {message, provider_id, model?, mode?, budget?, approval_id?}`.
User text is plain text. An assistant `answer` is shown only if it validates as `{answer, evidence_refs, unknowns}`.
Evidence refs link to evidence cards, unknowns are listed, and failed or invalid answers say so.

**Compare:** pick 2–4 models (per-provider model choice); a per-target estimate table; then
`POST /analysis/compare-models {investigation_id, targets, mode, budget?, approval_id?}`. Each model's analysis is
shown in its own column with verdict, confidence, summary and recommendation kinds. Below come the `disagreements`
values per model and the `failed` targets, plus the agreement tag and the server note. Nothing is averaged. The latest
comparison loads from the `ai.compare` analysis.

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
  - Delete; Test (`ai.test` result: ok, reason, latency, models listed); Find models (`ai.models` result).
- **AI usage:** `GET /usage?since=` totals and rows. Cost is "unknown" or "+ unknown" when not complete.
- **Intelligence providers:** sends-to host, state (available, configured), key requirement, cache TTL, `reason`. Configure with `POST /intelligence/providers/:id/config {enabled, api_key? | clear_api_key?}`; the key is 8–512 printable characters, checked client-side.
- **Static tools:**
  - `GET /tools` shows status (unconfigured, configured, ok, error, changed, missing, each explained), version, path, sha256 prefix, checked time, description and limitations.
  - Set or change: `POST /tools/:id/config {path}`, or `{path, rules_dir}` for YARA. The UI warns early when the file is not an `.exe` named with the tool's prefix. Remove: `{path: null}`.
  - Check version: `POST /tools/:id/test`. Server path errors show their `details.errors[0].code`.
- **Capabilities:** `GET /features`.

### Audit log
`GET /audit?category=&action=&limit=50&offset=`.

## 3. Endpoint → function map (status after pass 1b)

| Function (`lib/v1/api.ts`, `approvals.ts`) | Call | Validator | Status |
|---|---|---|---|
| `getFeatures`, `getSettings`, `setSetting` | `/features`, `/settings` | `features`, `settings`, `settingSet` | real, captured |
| investigations, evidence, jobs, audit, artifacts | foundation routes | see types | real, captured |
| `listProviders`, `saveProvider`, `deleteProvider`, `testProvider`, `discoverModels` | `/providers…` | `items(aiProvider)`, `aiProvider`, `{id, deleted}`, `accepted` | real, captured |
| `estimateAnalysis` | `POST /analysis/estimate` | `{estimate}` (incl. compare `targets`) | real, captured (local, cloud, chat, compare) |
| `explain`, `postChat`, `listChat`, `compareModels` | explain/chat/compare | `accepted`, `chatAccepted`, `paged(chatMessage)` | real, captured |
| `getAnalysis`, `listAnalyses`, `getUsage` | `/analysis/:id`, `/analysis`, `/usage` | `analysis`, `paged(analysis)`, `usage` | real, captured |
| `listIntelProviders`, `configureIntelProvider` | `/intelligence/providers…` | `items(intelProvider)`, `intelProvider` | real, captured |
| `startResearch`, `getResearch`, `getIntelSource` | `/analysis/research…`, `/intelligence/sources/:id` | `researchAccepted`, `research`, `intelSource` | real, captured (incl. 403 preview) |
| `startStatic`, `getStatic`, `listStrings`, `listImports`, `listCapabilities` | static routes | `accepted`, `staticResult`, `paged(...)` | real, captured (PE + unsupported file) |
| `listTools`, `configureTool`, `testTool` | `/tools…` | `paged(tool)`, `tool`, `accepted` | real, captured (list, get, 422 config, 503 test) |
| `listProposals`, `submitProposal`, `previewProposal`, `rejectProposal`, `listRuleExceptions` | rules routes | `paged(proposalRecord)`, `proposalRecord`, `{preview}`, `paged(ruleException)` | real, captured |
| `acceptProposal`, `rollbackException` (approvals.ts) | accept / rollback | `{proposal, exception}`, `{exception}` | real, captured |
| `issueApproval` | `POST /approvals` | `{approval}` | real, captured for all four actions |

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
- The responses were scrubbed of host-specific paths and names and saved as `ui/src/features/__fixtures__/captured/contract.ts`. `features/contract.test.ts` checks:
  - every success response against the matching client validator
  - every error answer parses into the typed envelope with an actionable reason
  - the doc examples (`__fixtures__/captured/docs-examples.ts`) also pass
- `approvals.test.ts` checks that the captured `approval_request` objects are what the UI posts.
- `present.test.ts` checks that `aiContextDigest` reproduces the captured analysis's `evidence_digest`.

## 6. Security properties (tested where marked ✓)
- Token only in `X-Token`; URLs carrying credentials are refused ✓.
- No raw HTML. Untrusted values (sample strings, provider text, model output, previews) are React text ✓.
- Only https provider pages without credentials or IP hosts become links (`noreferrer noopener`) ✓. Indicators, strings, previews and intel request URLs are text ✓.
- Approvals are requested only from a confirm handler ✓. For AI and intel, the server-prepared approval input is used verbatim ✓. A cloud run without an `approval_request` cannot be sent ✓. Rule accept requires a preview, a confirmation and a `rules.accept` approval ✓.
- API keys live only in dialog state, are sent once and cleared, and are never stored in the browser.
- Fixtures live only under `**/__fixtures__/` and are absent from the production bundle (grep of `dist/` = 0).

## 7. Dev fixture mode
Run the `vite` dev server with `?fixtures` in the URL. The `import.meta.env.DEV` guard removes this mode from
production builds. AI, intel, rules and static endpoints are answered with the captured synthetic shapes and a banner
says so. Foundation calls are forwarded through the Vite proxy; they need a real token and `SENTINEL_DEV_ORIGIN`.

## 8. Limitations
- Behavior, Timeline and History tabs, the deep function viewer, reference comparison and the sandbox lab are pass 2.
- Evidence beyond 1000 rows per investigation is not loaded (shown as "loaded the first N of M"). The AI freshness tag is then "unknown".
- Chat lists up to 200 messages; the analyses list reads the newest 50.
- Static tool runs were only captured for unconfigured tools: no real capa, FLOSS, DIE or YARA exists here. Per-tool `findings` are rendered as escaped JSON, not as typed tables.
