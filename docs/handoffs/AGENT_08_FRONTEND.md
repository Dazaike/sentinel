# Agent 8 handoff — React/shadcn investigation UI (pass 1 of 2)

Branch `agent/08-frontend`, worktree `C:/Users/user/sentinel-wt/a08`, based on the Wave 1 base `53b9587`.
Published interface: `docs/api/frontend.md` (screens, every endpoint call and request body, assumptions, dev mode).

## Scope completed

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
`{client,sse,jobs,approvals,present}.test.ts`; `ui/src/features/` — `shared/{kit.tsx,layout.tsx,useV1.ts}`,
`analysis/{ExplainPanel,JobProgress,ApprovalDialog,views}.tsx`, `investigations/{InvestigationsView,InvestigationDrawer,
OverviewTab,EvidenceTab,explain}.tsx`, `investigations/{data,evidence,explainContext,targets}.ts`,
`research/ResearchTab.tsx`, `static/StaticTab.tsx`, `rules/RulesTab.tsx`, `settings/SettingsView.tsx`,
`audit/AuditView.tsx`, fixtures (`investigations/ analysis/ research/ static/ rules/ dev/` `__fixtures__`),
`features/fixtures.test.ts`, `features/render.test.tsx`; `docs/api/frontend.md`; this file.

No backend, foundation, `server.py`, `tests/`, `package.json` or `bun.lock` changes. No migrations.

## Tests run (from `ui/` in the worktree)

| Command | Result |
|---|---|
| `./node_modules/.bin/tsc.exe -b` | pass, no output |
| `./node_modules/.bin/oxlint.exe` | 10 warning lines, 0 errors — identical count to the unmodified tree at `HEAD` measured the same way (`grep -c warning`), all in pre-existing files; no new warnings |
| `./node_modules/.bin/vite.exe build` | built (`dist/` in the worktree, gitignored); grep of `dist/assets/*.js` for fixture markers = 0 |
| `bun test` | **86 pass, 0 fail** across 7 files (client/auth/error envelope/validation, SSE parser, job follow incl. SSE + polling fallback + abort + cancel, approval boundaries, budget/estimate/redaction/freshness/indicators/link policy, fixture-vs-contract validation, static render tests for escaping, links, no external fetch elements, no fabricated scores/progress, disabled tabs) |
| `python -m unittest discover -s tests -t .` (worktree root) | **124 tests OK** (unchanged backend) |

## Integration steps for the lead

1. Merge the branch; nothing to add to `DEFAULT_PACKAGES` (frontend only).
2. Rebuild `ui/dist` (`bun run build` in `ui/`) so `server.py` serves the new UI.
3. After Agents 2–5 merge, open each screen against the real server (fixture-only paths are listed in
   `docs/api/frontend.md` §3) and confirm the §4 assumptions, in particular the approval binder `target`/`params`
   for `ai.cloud_transfer`, `intel.lookup`, `rules.accept`, `rules.rollback`, the `POST /providers` body, the research
   result-ref kind and where `ai.*` evidence keeps the verdict. Any mismatch is a one-line change in
   `lib/v1/approvals.ts` / `lib/v1/api.ts`, or an owner-side fix.
4. If `bun-types` is ever added to `package.json`, delete `ui/src/lib/v1/bun-test.d.ts`.

## Proposed dependencies

None required. Optional: `bun-types` (dev) to replace the minimal ambient `bun:test` declaration.

## Unresolved questions

- Approval binder inputs (above) were not frozen in the ledger; I asked A05Rules about `rules.accept`/`rules.rollback`
  and got no answer before finishing.
- `GET /rule-proposals` filtering per investigation is not in §8; the UI filters client-side by `evidence_refs`.
- `POST /analysis/explain` has no `mode` in §8; the UI sends mode only to `/analysis/estimate`.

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

Behavior, Timeline, History tabs; deep function viewer, reference comparison, sandbox lab; AI chat, compare-models and
usage views; density options beyond the app's existing density. Evidence lists load at most 1000 rows per investigation.
