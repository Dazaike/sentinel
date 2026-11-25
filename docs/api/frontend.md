# Sentinel investigation UI — frontend contract (Agent 8, pass 1)

React 19 + Vite + Tailwind 4 + shadcn (`radix-mira`, hugeicons), same toolchain as the existing dashboard. No new
dependencies. This document lists the screens, the exact `/api/v1` calls each makes, the request bodies the UI sends
(so backend owners can check them against their schemas), and what is fixture-only until the owning package merges.

## 1. Code layout

| Path | What |
|---|---|
| `ui/src/lib/v1/client.ts` | `V1Client` (`get`/`post`/`raw`), `v1()` app-wide instance, `readToken()` (meta `sentinel-token`), `buildUrl`. Sends `X-Token`; refuses any URL that carries a token-like query parameter or the token value (`token_in_url_refused`, nothing is sent). |
| `ui/src/lib/v1/errors.ts` | `V1Error {code, message, status, requestId, details, reason}`, `parseErrorEnvelope`, `toV1Error`, `describeError` (title/message for display; `approval_invalid` reasons spelled out). Client-side codes: `network_error`, `http_error` (non-envelope error body), `invalid_response`, `aborted`, `token_in_url_refused`, `approval_boundary`. |
| `ui/src/lib/v1/validate.ts` | Tiny runtime validator (`obj`, `arr`, `oneOf`, `nullable`, `optional`, `withDefault`, `fraction`, …). Objects keep only declared keys, so added backend fields are ignored; renamed/mistyped fields and unknown enum values become `invalid_response` with the JSON path. |
| `ui/src/lib/v1/types.ts` | Runtime checks + inferred TS types for every foundation shape and every LEDGER §8 shape. |
| `ui/src/lib/v1/api.ts` | One typed function per endpoint (table in §3). |
| `ui/src/lib/v1/sse.ts` | Incremental `text/event-stream` parser (CR/LF/CRLF, split chunks, comments, `retry`, `id`). |
| `ui/src/lib/v1/jobs.ts` | `followJob(job, {signal, onUpdate})`: fetch-streaming SSE with `X-Token` + `Last-Event-ID`, falls back to `GET /jobs/:id/events?after=` polling (1.5 s) on 429 stream cap / non-SSE answer / dropped streams; `applyEvent` reducer (seq de-dup, stage list, nullable progress, result refs, partial keys, `late_result_discarded`); final `GET /jobs/:id`. |
| `ui/src/lib/v1/approvals.ts` | Approval boundary: `userConfirmed()`, `issueApproval(draft, confirmation)` (refuses without a confirmation object, sends `confirm: true`), `approvalProblem`, `explainBody`, `acceptProposal`, `rollbackException`, binder-input drafts per action. |
| `ui/src/lib/v1/present.ts` | Pure display logic: cost/tokens/time (unknown stays "unknown"), budget/retry rule, redaction-placeholder segmentation, transfer-preview summary, verdict/trust labels, `bundleDigest` (same algorithm as `EvidenceRepo.bundle_digest`), analysis freshness, intel cache state, public-indicator extraction, provider-link policy. |
| `ui/src/features/**` | Screens (below), shared kit (`shared/kit.tsx`, `shared/layout.tsx`, `shared/useV1.ts`), typed fixtures under `**/__fixtures__/`. |

## 2. Screens

Navigation gains **Investigations**, **Audit log** and **Settings** (below Exclusions, separated). These three use the
full width (the live Inspector column is hidden there); all existing views and the Inspector behave as before.

### Explain entry points (existing views)
- Inspector → process: **Explain process**; connection: **Explain connection**; scan-module finding rows: Explain icon next
  to the existing exclude icon. Scans table output: Explain icon on flagged, non-excluded rows next to "Exclude this row".
  Severity badges, exclusion buttons and their behaviour are unchanged.
- Click → `POST /investigations {target}` → opens the Investigations view with that investigation's drawer.
  Targets: process `{type:"process", pid, start?}` (start = WMI creation time when known), connection
  `{type:"connection", pid, proto (lower-cased tcp|udp), la, lp, ra?, rp}`, finding `{type:"finding", module, key}` where
  key = flag text (text modules) or row key (table modules). Over-long keys (>1000) / invalid module ids are refused
  client-side with a reason. 404 → "item is gone" dialog.

### Investigations view
- List: `GET /investigations?status=&target_type=&limit=50&offset=` with state/target filters, server pagination, reload.
  Columns: rule severity (legacy badge), target label, type, review state, created.
- Drawer (resizable: drag the left edge or focus it and use ←/→, Shift for larger steps, Home/End; full-screen overlay
  below the `lg` breakpoint). Header: label, copyable id, snapshot/updated time, reload, close. Review state select and
  notes (`POST /investigations/:id {status|notes, expected_revision}`; 409 shown).
- Tabs: Overview, Evidence, Research, Static, Behavior*, Timeline*, Rules, History*. (*) disabled content with
  "Available after advanced analysis integration." Visited job-running tabs stay mounted so a running job keeps its view.

**Overview**: rule severity card (deterministic flags, excluded flags struck through, source string) shown separately
from the **AI second opinion** card (qualitative verdict label + confidence word, summary, claims with stance and
evidence links, contrary evidence, unknowns, recommendations, model proposal (inert), model/provider/prompt version,
cached flag, usage, evidence digest, freshness tag `current|stale|freshness unknown`). Evidence completeness lists which
evidence families exist (snapshot/static/intel/AI/rules) and counts per trust class — no percentage. Jobs for the
investigation. **Ask for an AI explanation** panel (see job UX). Uses `GET /investigations/:id`,
`GET /investigations/:id/evidence` (pages of 200, up to 1000), `GET /jobs?investigation_id=` → `GET /analysis/:id` for
`result_refs` of kind `analysis`.

**Evidence**: trust-class counts; contradictory evidence (verdict `contradicts` claims, `contrary_evidence`, any
evidence `data.contradictions`); unknowns (verdict unknowns + `missing_fields`); filter by text/trust class; superseded
toggle. Each card: kind, trust class, source, observed/collected time, provenance tool+version, model/provider (AI rows),
digest, id, supersedes/superseded-by, decoded process/connection snapshot fields (all copyable text), legacy flags,
cache freshness (`fetched_at`/`expires_at`/`stale`), citations (`data.sources[]`/`data.source_ids[]`), verdict for `ai.*`
rows (validated; invalid model output is not rendered as a verdict), limitations, raw JSON (escaped, capped at 20 000
chars). Evidence references in verdicts jump to and focus the cited card; references to evidence outside the
investigation are flagged. Renders 50 cards at a time ("show more").

**Research** (intel): indicators extracted from current evidence — only 64-hex `sha256`, public IPv4/IPv6 (`ra`/`ip`
keys) and host names (`host`/`domain` keys, not `.local/.lan/...`); paths/command lines/user names/private addresses are
never offered. Providers from `GET /intelligence/providers` (enabled + configured, filtered by indicator type). Outbound
off → explained notice, button disabled. Review dialog lists the exact values and providers → on confirm
`POST /approvals {action:"intel.lookup", target:{investigation_id}, params:{indicators:[{type,value}], providers:[sorted ids]}, confirm:true}`
→ `POST /analysis/research {investigation_id, indicators, providers, force_refresh, approval_id}` → job → research id
from `result_refs` (kind `research` or `intel.research`) or `job.result.research_id` → `GET /analysis/research/:id`
table (status per item incl. `rate_limited`/`unconfigured`/`error`, cache state, fetched time, summary as escaped JSON,
sources on demand via `GET /intelligence/sources/:id`), contradictions, limitations.

**Static**: path prefilled from the snapshot record (`data.record.path`), editable; other paths in evidence offered;
artifact ids found in evidence (`data.artifact_id`, `data.target.artifact_id`, `data.artifact.id`) preselected.
`POST /artifacts {path}` → `GET /artifacts/:id` → `GET /artifacts/:id/static` (404 = not analyzed yet) →
"Run static analysis" `POST /analysis/static {artifact_id, level:"basic", investigation_id}` → job. Result tabs:
Overview (format, signature, packing, PE headers, sections table with entropy), Imports (`?offset&limit=100&q`),
Strings (`?offset&limit=100&q&kind`, values are copyable text, never opened), Capabilities (client filter; basis and
confidence shown, "imported ≠ used").

**Rules**: model-suggested proposal from the latest verdict shown inert with **Submit for review**
(`POST /rule-proposals {proposal, source:{kind:"model", analysis_id}}`, user click only). Proposals from
`GET /rule-proposals?limit=200` filtered to those citing this investigation's evidence (toggle shows all). Per proposal:
status (open proposals past `expires_at` show as expired and lose their actions), validation errors, **Preview effect**
(`POST /rule-proposals/:id/preview` → affected current/historical counts, examples, before/after semantics, rule
revision, preview expiry, limitations), **Accept…** only after a preview, in a dialog with acknowledgement checkbox →
`POST /approvals {action:"rules.accept", target:{proposal_id}, params:{preview_id}, confirm:true}` →
`POST /rule-proposals/:id/accept {approval_id, preview_id}`. **Reject…** with optional reason
(`POST /rule-proposals/:id/reject {reason}`). Exceptions (`GET /rule-exceptions`) with **Roll back…** dialog →
`POST /approvals {action:"rules.rollback", target:{exception_id}, params:{}, confirm:true}` → `POST /rules/:id/rollback {approval_id}`.
Nothing is submitted, previewed or accepted on drawer open or on receiving a model response.

### AI explanation job UX (Overview panel)
1. `GET /providers`; **Local models only** on by default (cloud providers hidden until switched off). Provider, model
   (list from `models`, free text when `models` is null), depth (quick/deep), token and cost budgets.
2. **Estimate** → `POST /analysis/estimate {investigation_id, provider_id, model, mode}`. Shows where it runs
   (local/cloud wording + icon), tokens in/out, cost (`unknown` when `price_known` false), time (`unknown` when null),
   whether approval is required, and the exact redacted transfer preview (digest, bytes, lines, redaction-mark count,
   fields sent/redacted, verbatim text with `<user>`-style placeholders highlighted, copy button). Changing
   provider/model/mode invalidates the estimate; estimates older than 5 minutes must be redone.
3. Local: **Run locally** → `POST /analysis/explain {investigation_id, provider_id, model, budget}` (no approval_id).
   Cloud (or `requires_approval`): requires a budget and a transfer preview; **Review and send…** dialog repeats
   destination host, model, budget, estimate and the full preview, requires a ticked acknowledgement, then
   `POST /approvals {action: estimate.approval_action ?? "ai.cloud_transfer", target:{investigation_id}, params:{provider_id, model, budget, payload_digest}, confirm:true}`
   → `POST /analysis/explain {…, approval_id}`.
4. Job: state tag, stage list, determinate bar only for a measured fraction, otherwise "not measurable"; live vs
   polling label; Cancel (`POST /jobs/:id/cancel`, shows `cancel_requested`); partial/failed/blocked/interrupted with
   error code+message; late-result note; log.
5. Retry: only via a fresh estimate (and, for cloud, a new single-use approval), and only if the run fits the budget
   after counting usage of earlier runs in this panel (analysis `usage`; runs without a result count their estimate,
   cost unknown for cloud). A cost cap with unknown pricing is never treated as satisfied.

### Settings view
- Network: `network.outbound_enabled` switch (default off) with explanation; enabling asks for confirmation;
  `POST /settings {key, value, expected_revision}`.
- AI providers: table (`GET /providers`), add/edit dialog → `POST /providers {id?, name, kind:"openai_compatible", endpoint?, enabled, default_model, pricing:{input_per_mtok, output_per_mtok, currency:"USD"}, limits:{timeout_s, max_output_tokens}, api_key?}`
  (`endpoint` omitted on edit when left blank; `api_key` only sent when typed, password field, cleared after submit,
  never stored in browser storage), delete with confirmation (`POST /providers/:id/delete`), **Test**
  (`POST /providers/:id/test` → job), **Find models** (`GET /providers/:id/models` → 202 job).
- Intelligence providers: table, configure dialog → `POST /intelligence/providers/:id/config {enabled, api_key?}`.
- Static tools: `GET /tools`, set path `POST /tools/:id/config {path}`, check `POST /tools/:id/test` → job.
- Capabilities: `GET /features` (feature flags and action policy, incl. disabled/locked reasons).
- A feature list endpoint answering 404 renders "package not installed"; `feature_unavailable` renders its reason.

### Audit log view
`GET /audit?category=&action=&limit=50&offset=` newest first; category select, exact action filter, details (escaped
JSON) per row, ids copyable.

## 3. Endpoint → function map

| Function (`lib/v1/api.ts`) | Call | Response check | Owner / status |
|---|---|---|---|
| `getFeatures` | `GET /features` | `features` | foundation, merged |
| `getSettings` / `setSetting` | `GET`/`POST /settings` | `settings` / `settingSet` | foundation, merged |
| `listInvestigations` / `getInvestigation` / `createInvestigation` / `updateInvestigation` | `/investigations…` | `paged(investigation)` / `investigation` | foundation, merged |
| `listEvidence` | `GET /investigations/:id/evidence` | `paged(evidence)` | foundation, merged |
| `listJobs` / `getJob` / `cancelJob` | `/jobs…` | `paged(job)` / `job` | foundation, merged |
| `followJob` | `GET /jobs/:id/events` (SSE, polling) | `jobEvent` / `jobEventsPage` | foundation, merged |
| `issueApproval` | `POST /approvals` | `{approval}` | foundation, merged (binders: feature owners) |
| `listAudit` | `GET /audit` | `paged(auditEvent)` | foundation, merged |
| `registerArtifact` / `getArtifact` | `/artifacts…` | `artifact` | foundation, merged |
| `listProviders` / `saveProvider` / `deleteProvider` / `testProvider` / `discoverModels` | `/providers…` | `items(aiProvider)` / `aiProvider` / any / `accepted` | Agent 2, **fixture-only until merge** |
| `estimateAnalysis` / `explain` / `getAnalysis` | `/analysis/estimate`, `/analysis/explain`, `/analysis/:id` | `{estimate}` / `accepted` / `analysis` | Agent 2, **fixture-only** |
| `listIntelProviders` / `configureIntelProvider` / `startResearch` / `getResearch` / `getIntelSource` | `/intelligence/…`, `/analysis/research…` | see types | Agent 3, **fixture-only** |
| `startStatic` / `getStatic` / `listStrings` / `listImports` / `listCapabilities` / `listTools` / `configureTool` / `testTool` | `/analysis/static`, `/artifacts/:id/…`, `/tools…` | see types | Agent 4, **fixture-only** |
| `listProposals` / `submitProposal` / `previewProposal` / `rejectProposal` / `listRuleExceptions` / `acceptProposal` / `rollbackException` | `/rule-proposals…`, `/rule-exceptions`, `/rules/:id/rollback` | see types | Agent 5, **fixture-only** |

Feature-package lists use `items(...)`: `{items:[…], page?}` (page tolerated missing). Accept/rollback/delete/config
success bodies are not pinned by the ledger, so any JSON object is accepted.

Example (sanitized) — `GET /api/v1/investigations?status=open&limit=50` with `X-Token: <token>`:
```json
{"items": [{"schema_version": 1, "id": "inv_0190a0b0c0d0e0f00112233445566", "target": {"type": "process", "id": "proc:4242:2026-01-01T00:00:00", "label": "fixture-sample.exe (PID 4242)"},
  "status": "open", "notes": "", "revision": 1, "snapshot_evidence_id": "ev_0190a0b0c0d0e0f0aabbccddeeff00",
  "rule_severity": {"level": 1, "severity": "low", "flags": [["low", "Unsigned binary"]], "excluded": null, "excluded_flags": [], "source": "legacy deterministic rules"},
  "created_at": "2026-01-01T00:00:00.000Z", "updated_at": "2026-01-01T00:00:00.000Z", "limitations": ["…"]}],
 "page": {"limit": 50, "offset": 0, "total": 1}}
```
A response with e.g. `"rule_severity": {"level": "high", …}` is shown as
`Unexpected response — $.rule_severity.level: expected integer, got string` with the request id.

## 4. Assumptions the backend owners should confirm

| Item | UI assumption |
|---|---|
| `ai.cloud_transfer` binder | target `{investigation_id}`, params `{provider_id, model, budget, payload_digest}` |
| `intel.lookup` binder | target `{investigation_id}`, params `{indicators:[{type,value}], providers:[sorted ids]}` |
| `rules.accept` / `rules.rollback` binders | target `{proposal_id}` + params `{preview_id}`; target `{exception_id}` + params `{}` |
| `POST /providers` body | fields listed in §2 Settings (`endpoint` = base URL; locality derived by the server) |
| AI analyses discovery | explain jobs are submitted with `investigation_id` and add `result_refs` kind `analysis` |
| `ai.*` evidence data | verdict at `data.result` or `data.verdict` (or `data` itself); `data.model`, `data.provider_id` |
| Research id | job `result_refs` kind `research`/`intel.research`, or `job.result.research_id` |
| Intel evidence citations | `data.sources[{url,title,provider,retrieved_at}]` and/or `data.source_ids[]` |
| `GET /rule-exceptions` item | `{id, proposal_id?, rule_id?, status ("active" enables rollback), created_at?, expires_at?, rolled_back_at?}` |

## 5. Security properties (tested where marked ✓)
- Token only in `X-Token`; URLs with token-like params or the token value are refused before sending ✓.
- No `dangerouslySetInnerHTML`, no raw HTML; untrusted values are React text ✓ (markup in fixtures renders escaped).
- Only https provider pages without credentials/IP hosts become links, always `target=_blank rel="noreferrer noopener"` ✓;
  extracted URLs, `javascript:` and http URLs are copyable text ✓. No images/iframes/scripts from data ✓.
- Approvals are requested only from a dialog confirm handler holding a `UserConfirmation` ✓; cloud explain always needs
  an approval even if the estimate says otherwise ✓; accept requires preview + confirmation + `rules.accept` approval ✓.
- API keys: password inputs in component state only, sent once, cleared, never in local/session storage.
- No periodic external requests; the UI only calls same-origin `/api/v1` and only on user action (lists load on view open).
- Fixtures: only under `**/__fixtures__/`; production bundle contains none (checked by grepping `dist/`).

## 6. Dev fixture mode
`vite` dev server with `?fixtures` in the URL (`import.meta.env.DEV` guard; the branch and the fixture modules are
removed from production builds). AI, intel, static and rules endpoints are answered with synthetic data and a banner
says so; foundation calls are forwarded unchanged through the Vite proxy (`/api` → `127.0.0.1:8765`). The dev
`index.html` carries the `__TOKEN__` placeholder, so those forwarded calls show `unauthorized` unless the lead serves a
real token and sets `SENTINEL_DEV_ORIGIN` (foundation §5); the fixture-answered screens work either way.

## 7. Limitations (pass 1)
- Behavior, Timeline, History tabs and the deep function viewer, reference comparison and sandbox lab are pass 2.
- Chat (`/investigations/:id/chat`), compare-models and `/usage` are not wired yet.
- Evidence beyond 1000 rows per investigation is not loaded (shown as "loaded the first N of M").
- Job lists for an investigation read the newest 50 jobs to find analyses.
