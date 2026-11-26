# Agent 8 handoff — React/shadcn investigation UI (pass 1 + 1b + 2)

Branch `agent/08-frontend`, worktree `C:/Users/user/sentinel-wt/a08`. Pass 1 was based on `53b9587`. Pass 1b
merged `main` (AI, intel, rules, then static) and reconciled the UI with the real backends. Pass 2 (on top of the
merged deep, sandbox and history backends) adds their screens.
Published interface: `docs/api/frontend.md`. §2 lists every screen with its calls; §3 the endpoint map; §5 the
real-backend verification.

## Fix round 1: QA-37 (bidi controls), after merging `main`

- `ui/src/lib/jsx/{display,jsx-runtime,jsx-dev-runtime}.ts`:
  - A JSX runtime wrapper (`jsxImportSource: "@/lib/jsx"`) passes DOM-element text and text attributes through `showControls`. Bidi controls then display as `⟨U+XXXX⟩`.
  - Component props, `value`/`defaultValue`, `href` and `download` are never touched.
  - Fast path: nothing is allocated unless a control is present.
- Config, one line each (approved by the lead): `ui/vite.config.ts`, `ui/tsconfig.app.json`, `ui/tsconfig.json`.
- Radix title, description and tooltip wrappers (`components/ui/{dialog,alert-dialog,tooltip}.tsx`) map their children with `displayText`.
- `CopyValue` shows a "direction controls" label and copies the exact value.
- Tests: `lib/jsx/display.test.tsx` (9). The QA test `test_finding_bidi_controls_rendered_raw_in_untrusted_text` passes without changes to the QA file.
- CSP verdict: compatible (frontend.md §6).
- Checks:
  - `tsc -b`: pass.
  - `oxlint`: 0 errors, 10 warnings, same as before.
  - `vite build`: main chunk 383 kB; fixture markers in `dist` = 0.
  - `bun test`: 306 pass, 0 fail across 10 files.

## Pass 2 (deep analysis, sandbox, history)

- **Deep analysis** (drawer tab "Static & deep", below the static results; lazy chunk):
  - Ghidra status; Decompile job; function table (search, capability filter, 50 per page) and function viewer.
  - Pseudocode is escaped `<pre>` text labelled "Untrusted decompiler output"; it is never sent anywhere by the UI.
  - Share-to-investigation dialog: metadata only by default, pseudocode only for ticked functions. It shows the exact request and the exact (≤ 16,000 characters) pseudocode that will be stored, and never sends `approval_id`. Code transfer is shown as unavailable with the server's reason.
  - Reference builds: register (local path + provenance) and list. Official-source retrieval is shown as unavailable with the server's reason.
  - Comparison job and result: comparability + reasons, explicit denominators, "Similarity is not a probability of maliciousness", security-relevant changes, limitations.
  - Settings → Deep analysis (Ghidra): set, remove and re-check the path.
- **Sandbox lab** (new nav entry):
  - Status with blockers, and backends with checks, coverage and limitations.
  - Preflight; sessions list and detail with transitions, report ("Quiet ≠ clean", coverage gaps) and cursor-paged events.
  - **Start is always disabled while `execution.available` is false and shows the server's reason** (`sandbox/gate.ts`, tested).
  - Stop is scoped to the session (confirmation, `{}` body). Cleanup is a separate approval-gated action (`sandbox.cleanup`). Reconcile is available for interrupted sessions.
- **Drawer tabs:** Behavior, Timeline and History are enabled and backed by real endpoints; Graph and "Replay & export" are new tabs.
  - Behavior: `sandbox.report` evidence plus the sessions matching the investigation or its file; clear empty state.
  - Timeline: `at_quality`, gaps, PID-reuse warnings, "Correlation, not causation".
  - Graph: accessible adjacency list with edge provenance and certainty, plus a truncation notice.
  - History: first/last seen, versions, hash changes, rule events, FP reviews with an entry form, replays, watch hits.
  - Replay & export: rules replay and AI replay (reusing the estimate/approval `RunFlow`). Export as md/json/html: raw only via an explicit checkbox plus the server's `approval_request`; the file is saved via a Blob and `<a download>`, and HTML is never rendered.
- **Baselines & watchlists** (nav):
  - Baselines: create a draft; approve through a confirmation that issues the server's `approval_request` verbatim; compare, including stale exclusions.
  - Watchlists: add, delete and list hits.
- **Health & storage** (nav): detector health, plus storage with approval-gated cleanup.
- **Approvals** (`lib/v1/approvals.ts`):
  - `serverApprovalDraft`, `approvalRequestOf`, `request*Approval` (these ask the privileged endpoint without `approval_id`; the server answers 403 with the request).
  - `approveBaseline`, `exportRaw`, `storageCleanup` (repeats the approved `before`), `draftSandboxCleanup` / `cleanupSandboxSession`, `draftSandboxStart` / `startSandboxSession`, `aiReplayBody`.
- **Errors:** next-step texts for deep, sandbox and history 409 reasons, and the `payload_too_large` title.
- **Bundle:** `React.lazy` for Investigations, Settings, Audit, Sandbox lab, Baselines and Health. The investigation drawer, deep panel and history tabs are also lazy. Main chunk 638 kB → **387 kB**. No fixture code in `dist` (grep `__fixtures__|contract2` = 0).
- **Fixtures:** `__fixtures__/captured/contract2.ts` holds 96 responses (12 errors) captured from `AppEnv(DEFAULT_PACKAGES)` with the backend test fakes (frontend.md §5). It is used by `features/pass2.test.tsx` and by the dev fixture transport (read-only pass-2 GETs). The capture script and `tmp/` were deleted.
- `TabsTrigger`'s `unavailable` prop was removed; nothing uses it any more.
- **AI model discovery (QA-24, lead contract change):** Settings → AI providers has "Models" (stored list from `GET /providers/:id/models` → `{provider_id, items, discovered_at, stale}`, no network, paged, discovery time and staleness shown) and "Discover models" (`POST /providers/:id/models {}` → 202 `ai.models` job; the stored list is re-read when it finishes). `discoverModels` is now a POST; `getProviderModels` + `T.providerModels` are new. Shape confirmed with the AI owner (F02Ai); not captured from a real backend in this branch because the AI fix lands in parallel.

### Pass 2 files

New:
- `ui/src/features/deep/{DeepPanel,References,GhidraSettings}.tsx`, `deep/{share,status}.ts`
- `ui/src/features/sandbox/{SandboxView,session}.tsx`, `sandbox/gate.ts`
- `ui/src/features/history/{BehaviorTab,TimelineTab,GraphTab,HistoryTab,replay,BaselinesView,HealthView,ServerApproval}.tsx`, `history/{download,logic}.ts`
- `ui/src/features/shared/useFeatures.ts`, `ui/src/features/pass2.test.tsx`, `ui/src/features/__fixtures__/captured/contract2.ts`

Modified:
- `App.tsx` (lazy views, new views, banner), `components/Chrome.tsx` (nav), `lib/types.ts` (`View`)
- `lib/v1/{types,api,approvals,errors}.ts`
- `features/shared/{kit,layout}.tsx`, `features/analysis/AiPanel.tsx` (provider gate shared with `AiReplayPanel`)
- `features/investigations/{InvestigationDrawer,InvestigationsView}.tsx`, `features/static/StaticTab.tsx`, `features/settings/SettingsView.tsx`, `features/dev/__fixtures__/transport.ts`

### Pass 2 checks (from `ui/` in the worktree)

| Command | Result |
|---|---|
| `./node_modules/.bin/tsc.exe -b` | pass, no output |
| `./node_modules/.bin/oxlint.exe` | 0 errors, 10 warnings: the pass-1 baseline count, all in pre-existing files |
| `./node_modules/.bin/vite.exe build` | builds; main chunk 387 kB, no chunk over 500 kB; fixture markers in `dist/assets/*.js` = 0 |
| `bun test` | **280 pass, 0 fail** (8 files; 116 in `pass2.test.tsx`, incl. 2 for QA-24 model discovery) |
| `python -m unittest discover -s tests -t .` (worktree root) | **487 tests OK** (branch base `c22a2bb`, before the QA merge, so no `tests/qa`) |

### Backend observations (no backend changes made)

- `GET /sandbox/sessions` has no `investigation_id`/`artifact_id` filter, so the Behavior tab filters the newest 200 sessions client-side (and says so when more exist).
- History approval requests are obtained by calling the privileged endpoint without `approval_id` (documented 403 with `details.approval_request`). A dedicated "prepare approval" read would avoid the deliberate 403s in the audit log.

## Pass 1b (reconciliation with merged backends)

- **AI approval:**
  - `POST /approvals` now carries `estimate.approval_request` verbatim; `payload_digest` and other self-built params are gone.
  - Explain, chat and compare send the approved `params` (provider, model, mode, budget, message or targets) plus `approval_id`.
  - A cloud estimate without `approval_request`, or with server `available:false` / `budget.ok:false`, cannot be sent.
- **AI shapes:** real Provider, Estimate (incl. compare `targets`, worst case, cache, `unavailable_fields`), Analysis (failure, validation, transfer, kind-specific `result`), Usage and ChatMessage. The provider body now follows `sentinel.ai.schemas.PROVIDER`.
- **AI discovery and freshness:** analyses come from `GET /analysis?investigation_id=`. Freshness replicates the AI `ContextBuilder` evidence digest; a test checks it against a captured analysis.
- **New AI screens:**
  - Evidence-scoped chat: shows `evidence_refs` and unknowns; invalid answers are not shown.
  - Compare models: one column per model, disagreements and failures, never averaged.
  - AI usage table in Settings.
- **Intel:**
  - The approval is built from the research endpoint's 403 `approval_required` details, and the dialog shows `details.preview` verbatim.
  - `research_id` comes from the 202 answer.
  - Real provider, research and source shapes, plus `intel.reputation` evidence (`results[]`, object contradictions, citations).
- **Rules:**
  - Real proposal record: digest `revision`, `verification`, `rule`, `semantics`, `decision`.
  - Preview counts include `already_excluded`, `unverifiable` and `not_matching`, with example tables.
  - Unsupported proposals are reject-only.
  - Server-side `investigation_id` filter.
  - Typed `{proposal, exception}` and `{exception}` answers.
  - 409 reasons and 422 `details.errors` (e.g. `rule_not_exceptable`) are shown as next steps.
- **Static (after merging `main`):**
  - Status `completed|partial|malformed|unsupported|failed`, each explained.
  - Signature, packing and install-time estimate show their `limitations` next to the value.
  - Indicators, strings, PDB path and version info are plain copyable text.
  - Level choice: basic or advanced. Strings filter by encoding; capabilities are paginated by category; imports show delay-load.
  - Tools settings follow §4: prefix and `.exe` hint, YARA `rules_dir`, unconfigure (`path:null`), every status explained, server path codes shown.
- **Fixtures** are now built from responses captured from `AppEnv(DEFAULT_PACKAGES)` (`features/__fixtures__/captured/contract.ts`, 68 responses, host-specific values scrubbed) plus the doc examples. The dev fixture transport serves the same shapes.

## Pass 1 scope

- **Typed v1 client** (`ui/src/lib/v1/`): `X-Token` auth (token never in URLs; token-bearing URLs refused client-side),
  error-envelope parsing into `V1Error` with code/message/status/request id/details, defensive runtime validation of every
  response (invalid or stale shapes become a visible `invalid_response` error with the JSON path, never a crash), typed
  wrappers for all foundation routes and all LEDGER §8 AI/intel/static/rules routes.
- **Jobs**: authenticated SSE over `fetch` streaming (header token, `Last-Event-ID`, `?after=`), reconnect on
  `event: reconnect`, fallback to polling on 429 stream cap / non-SSE answer / repeatedly dropped streams, seq de-dup,
  stage-based progress with nullable progress (indeterminate shown as "not measurable"), cancel, partial/failed/blocked/
  interrupted display, late-result note.
- **Approval boundary** (`lib/v1/approvals.ts`): approvals are requested only with a `UserConfirmation` created in a dialog
  confirm handler (`POST /approvals … confirm:true`), then the privileged endpoint is called with `approval_id`; cloud AI is
  always gated even if an estimate says otherwise; rule accept needs preview + confirmation + `rules.accept` approval;
  rollback needs confirmation + `rules.rollback` approval.
- **Explain** entry points: Inspector process / connection / scan-finding rows, and flagged rows of table scan output →
  `POST /investigations` → opens the investigation. Severity display and exclusion buttons untouched.
- **Investigations view** (new nav entry) with state/target filters, pagination and a resizable (pointer + keyboard)
  drawer: Overview (rule severity separate from qualitative AI verdict, evidence completeness without scores, freshness of
  the latest analysis via the server's bundle-digest algorithm, AI explanation job panel, jobs), Evidence (provenance,
  trust class, limitations, contradictions, unknowns, citations, model/version, cache freshness, in-app evidence links),
  Research (indicator selection, providers, exact-value approval, results with stale/rate-limited states and sources),
  Static (register artifact from snapshot path, run analysis, sections/imports/strings/capabilities with pagination and
  search), Rules (model suggestion submit-on-click, preview with affected counts and before/after semantics, accept with
  confirmation + approval, reject, rollback, expiry), Behavior/Timeline/History disabled with the pass-2 reason.
- **AI job UX**: local-only default, provider/model/depth, budgets, estimate (tokens/time/cost with "unknown"), explicit
  local/cloud wording, exact redacted transfer preview, approval dialog for cloud, cancel, retry only through a fresh
  estimate within the remaining budget, estimate staleness (5 min / settings change).
- **Settings view**: outbound toggle (explained, default off, confirm on enable), AI providers list/create/edit/delete/
  test/find-models (write-only key field), intelligence provider config, static tool path/check, feature/action status.
- **Audit log view**: category/action filters, pagination, escaped details.
- **Fixtures** only under `ui/src/features/**/__fixtures__/` (marked synthetic; hostile markup/URLs included on purpose);
  used by tests and by the opt-in dev-only fixture mode (`vite` + `?fixtures`, guarded by `import.meta.env.DEV`; verified
  absent from `vite build` output).

## Files

Modified (delegated root composition / Explain hooks): `ui/src/App.tsx`, `ui/src/components/Chrome.tsx`,
`ui/src/lib/types.ts` (`View` only), `ui/src/components/Inspector.tsx` (three Explain buttons, imports),
`ui/src/views/Scans.tsx` (Explain icon on flagged table rows).

New: `ui/src/lib/v1/{client,errors,validate,types,api,sse,jobs,approvals,present,testkit}.ts`, `bun-test.d.ts`, tests
`{client,sse,jobs,approvals,present}.test.ts`; `ui/src/features/`:
- `shared/{kit.tsx,layout.tsx,useV1.ts}`
- `analysis/{AiPanel,RunFlow,JobProgress,ApprovalDialog,views}.tsx`
- `investigations/{InvestigationsView,InvestigationDrawer,OverviewTab,EvidenceTab,explain}.tsx`, `investigations/{data,evidence,explainContext,targets}.ts`
- `research/ResearchTab.tsx`, `static/StaticTab.tsx`, `rules/RulesTab.tsx`, `settings/{SettingsView.tsx,providerBody.ts}`, `audit/AuditView.tsx`
- fixtures (`__fixtures__/captured/{contract,docs-examples}.ts`, plus `investigations/ analysis/ research/ static/ rules/ dev/` `__fixtures__`)
- `features/contract.test.ts`, `features/render.test.tsx`

Plus `docs/api/frontend.md` and this file. Pass 1b deleted `analysis/ExplainPanel.tsx` and `features/fixtures.test.ts`.

No backend, foundation, `server.py`, `tests/`, `package.json` or `bun.lock` changes. No migrations.

## Tests run (from `ui/` in the worktree)

| Command | Result |
|---|---|
| `./node_modules/.bin/tsc.exe -b` | pass, no output |
| `./node_modules/.bin/oxlint.exe` | 10 warning lines, 0 errors. Same count as the unmodified base tree measured the same way (`grep -c warning`); all are in pre-existing files, so no new warnings. |
| `./node_modules/.bin/vite.exe build` | builds (`dist/` stays in the worktree, gitignored). Fixture markers in `dist/assets/*.js` (grep) = 0. Main chunk 638 kB, above Vite's 500 kB advisory. |
| `bun test` | **163 pass, 0 fail** across 7 files:<br>• client: auth, errors, validation<br>• SSE parser<br>• job follow: SSE, polling fallback, abort, cancel<br>• approval boundary against captured `approval_request` / intel details / rules binder inputs<br>• budget, redaction (incl. escaped placeholders) and links<br>• AI context digest vs a real analysis<br>• all 68 captured real responses and the doc examples against the validators; error envelopes and reasons<br>• static rendering: escaping, links, no external fetch, no scores, chat, compare, intel preview, static overview |
| `python -m unittest discover -s tests -t .` (worktree root, after merging `main`) | **335 tests OK** |

## Integration steps for the lead

1. Merge the branch. Nothing goes in `DEFAULT_PACKAGES` (frontend only).
2. Rebuild `ui/dist` (`bun run build` in `ui/`) so `server.py` serves the new UI.
3. If `bun-types` is ever added to `package.json`, delete `ui/src/lib/v1/bun-test.d.ts`.
4. To refresh `features/__fixtures__/captured/contract.ts` after backend changes, rerun the same kind of capture: `AppEnv(DEFAULT_PACKAGES)` with the backend test fakes. The script was throwaway and is deleted; its steps are in frontend.md §5.

## Proposed dependencies

None required. Optional: `bun-types` (dev) to replace the minimal ambient `bun:test` declaration.

## Remaining gaps

- Not exercised against a live browser and server; only `AppEnv` responses through the validators and static rendering. Interactive behaviour needs a manual check by the user.
- Static per-tool `findings` (capa, FLOSS, DIE, YARA) render as escaped JSON. No real tools exist here, so only unconfigured tools were captured.
- Sandbox Start/approval UI is unreachable while execution is disabled and was never run against an executing backend.
- Graph is an adjacency list (no drawing). Some secondary structures render as escaped JSON: decompilation `program`, replay `versions`, recorder counters, comparison `inputs`/`resources`.

## Security implications

- Untrusted data (sample strings, command lines, provider summaries, model output) is rendered only as React text;
  raw JSON is escaped and length-capped. Only https provider source pages become links (`noreferrer noopener`); no data
  can create images, iframes, scripts or auto-fetches (render tests check this).
- API keys exist only in component state of the open dialog, are sent once and cleared; nothing is written to
  local/session storage.
- The UI cannot issue an approval without a dialog confirmation and never accepts/previews/submits rule changes on drawer
  open or model response; the server remains the authority (binding recomputation, single-use consumption).
- The outbound toggle can only be changed explicitly in Settings (with confirmation when enabling).
- Pass 2: pseudocode, sandbox events, timeline summaries, graph labels and export content are rendered only as text;
  exported HTML is saved as an `application/octet-stream` Blob and never displayed. The sandbox Start control cannot be
  enabled while the server reports execution unavailable, and no screen claims containment. Every history/sandbox
  approval is issued only from a dialog confirmation with the server's `approval_request` (or the documented binder
  input for `sandbox.cleanup`/`sandbox.start`).

## Not implemented (out of scope)

Density options beyond the app's existing density. Evidence lists load at most 1000 rows per investigation.
