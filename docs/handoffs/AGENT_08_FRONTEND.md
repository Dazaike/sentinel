# Agent 8 handoff — React/shadcn investigation UI (pass 1 + 1b of 2)

Branch `agent/08-frontend`, worktree `C:/Users/user/sentinel-wt/a08`. Pass 1 was based on `53b9587`. Pass 1b
merged `main` (AI, intel, rules, then static) and reconciled the UI with the real backends.
Published interface: `docs/api/frontend.md`. §4 marks each pass-1 assumption as confirmed or changed; §5 describes the
real-backend verification.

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
- The production JS chunk is 638 kB (above Vite's 500 kB advisory); the investigation screens could be lazy-loaded later.

## Security implications

- Untrusted data (sample strings, command lines, provider summaries, model output) is rendered only as React text;
  raw JSON is escaped and length-capped. Only https provider source pages become links (`noreferrer noopener`); no data
  can create images, iframes, scripts or auto-fetches (render tests check this).
- API keys exist only in component state of the open dialog, are sent once and cleared; nothing is written to
  local/session storage.
- The UI cannot issue an approval without a dialog confirmation and never accepts/previews/submits rule changes on drawer
  open or model response; the server remains the authority (binding recomputation, single-use consumption).
- The outbound toggle can only be changed explicitly in Settings (with confirmation when enabling).

## Not implemented (pass 2 or out of scope)

Behavior, Timeline and History tabs; deep function viewer; reference comparison; sandbox lab; density options beyond the
app's existing density. Evidence lists load at most 1000 rows per investigation.
