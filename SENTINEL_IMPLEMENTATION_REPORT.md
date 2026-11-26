# Sentinel upgrade — implementation report

Lead engineer report for the agent-pack upgrade (`sentinel-agent-pack/sentinel-agent-pack/00_MASTER_PROMPT.md`).
Status: **DRAFT — QA (Agent 10) and frontend pass 2 (Agent 8) results are pending; sections marked PENDING are updated
at the end.**

Facts below are things the lead ran or read. Anything not observed is marked **[unverified]** or **[assumption]**.

## 1. What exists now

Sentinel keeps its original single-process design: `server.py` (Python 3.10 stdlib `ThreadingHTTPServer`, 127.0.0.1:8765)
with the existing live monitoring, scan modules, deterministic rules and per-item exclusions, plus a new `/api/v1` API built
from the `sentinel/` package. The legacy endpoints and grading are unchanged; v1 is additive and isolated (if it fails to
start, `/api/v1/*` answers 503 `v1_unavailable` and the legacy dashboard keeps working).

| Package | Owner | Delivered | Enabled by default |
|---|---|---|---|
| `sentinel/foundation` | Agent 1 | SQLite store with migrations, HTTP layer (auth, Host/Origin, body limits, request IDs, error envelope, SSE + polling), job manager (light/heavy pools, cancel, timeout, partial, restart → `interrupted`), single-use scoped approvals, action policy, audit log, artifact identity (SHA-256, path safety, re-verification), evidence/observations/analyses/investigations, DPAPI credential store, redaction, safe outbound transport, feature flags, legacy bridge | yes |
| `sentinel/staticanalysis` | Agent 4 | Non-executing PE32/PE32+ parser in an isolated worker process (job object: memory, single process, UI restrictions, timeout, output cap), Authenticode observation, strings/indicators, capability classification, optional capa/FLOSS/DIE/YARA adapters with pinned tool hashes | yes (tools off until configured) |
| `sentinel/intel` | Agent 3 | VirusTotal, MalwareBazaar, URLhaus, AbuseIPDB adapters; local reader of the last autoruns VirusTotal results; sources, cache with TTLs, contradictions; approval-bound lookups | local autoruns reader yes; remote providers off until configured + outbound enabled |
| `sentinel/ai` | Agent 2 | OpenAI-compatible providers (locality derived from endpoint), evidence-only context, prompt-injection separation, redaction for cloud, schema/citation validation, Explain, chat, Compare Models, estimates, budgets, cache, usage | local providers yes; cloud needs outbound + key + per-payload approval |
| `sentinel/rules` | Agent 5 | Stable IDs for every legacy rule, hash-scoped proposals, dry-run preview, approval-bound accept, rollback, expiry, journal, `server.py` hooks | yes (no exception exists until a user accepts one) |
| `sentinel/deep` | Agent 6 | Ghidra headless adapter (fixed export script, pinned launcher), function storage/search/viewer, reference registration, artifact-vs-reference comparison | comparison/references yes; Ghidra off until configured |
| `sentinel/sandbox` | Agent 7 | Read-only detection of Sandboxie-Plus / Windows Sandbox, fail-closed preflight, session state machine, approvals, telemetry model, reports | detection/preflight yes; **execution disabled** |
| `sentinel/history` | Agent 9 | Live/module observation recorder, timeline, history, graph, baselines, watchlists, FP journal, detector health, rules/AI replay, Markdown/JSON/HTML export, storage view/cleanup | yes |
| `ui/` | Agent 8 | v1 client, Explain entry points, investigations + drawer, AI/intel/static/rules screens, settings (outbound toggle, providers, tools), audit log; pass 2 PENDING | yes |
| lead | Lead | ledger/contracts, composition root (`sentinel/app.py`), `server.py` wiring, integration fixes, integration tests | — |

API surface: 112 `/api/v1` routes (foundation 21, history 21, deep 15, ai 14, sandbox 13, rules 12, staticanalysis 9,
intel 7), counted from the composed router. Migrations: `1 foundation_core, 100 ai_core, 200 intel_core, 300 static_core,
400 rules_core, 500 deep_core, 600 sandbox_core, 700 history_core`.

## 2. How the work was organised (process facts)

- The repository was **not** a git repository. The lead ran `git init`, added a root `.gitignore` (excludes `results/`,
  `tools/`, `ui.zip`, `ui/node_modules/`, `ui/dist/`, caches, `*.db*`) and committed the existing tree as baseline
  `884bc95` so agents could use isolated worktrees and every change is reviewable. Nothing was pushed. To undo: delete
  `.git/` and `.gitignore`, and the worktrees under `C:/Users/user/sentinel-wt/` (`git worktree remove` first).
- Contracts lived in `docs/integration/LEDGER.md` (ownership, migration ranges, composition, API conventions, evidence
  vocabulary, action names, frozen endpoint shapes, decisions D1–D8). Each agent worked in its own worktree/branch
  (`agent/NN-name`) with exclusive file ownership; the lead merged with `--no-ff` in the master-prompt order
  (foundation → static/intel → AI → rules → frontend; then sandbox, deep, history).
- Deviations: Agents 7 and 9 started before static/frontend finished merging (no dependency); Agent 8 pass 1 was merged
  after a reconciliation pass against the real backends; Agent 8 pass 2 had to be redeployed as a fresh session after the
  first session stopped on an API rate limit (its partial work, the provider-link allowlist, was preserved as `fdc7549`).
- Handoffs: `docs/handoffs/AGENT_NN_*.md`; per-package interfaces: `docs/api/*.md`.

## 3. Lead integration changes (beyond agent deliverables)

| Change | Why |
|---|---|
| `server.py` v1 hook (`start_v1`, `v1_dispatch`) reviewed and merged | additive, failure-isolated |
| `server.py` rules hooks (`apply_live`, `active_flags`, `apply_module`) | accepted exceptions affect legacy grading (D8); identity when no exception |
| `server.py` history hooks (`record_live`, `record_live_error`, `record_module`) | observation recording, non-blocking, no network |
| `LegacyBridge.module_raw` | rules preview / history need findings that exclusions hide |
| Loopback local AI not gated by `network.outbound_enabled`; Sentinel's own port refused as provider | local is not egress; avoid self-requests |
| Outbound cross-host redirects keep only `Accept`/`Accept-Language`/`User-Agent` and never re-send a body | Agent 3 found provider auth headers (`Key`, `Auth-Key`) would follow a redirect |
| Light job pool 2 → 4 workers | AI/intel jobs are network-bound and long |
| Drain unread request bodies before early v1 error replies | Windows reset connections on early 401/403 (intermittent test failures) |
| `history.storage_cleanup` action | required by history cleanup |
| `App.close()` closes package services | sandbox watchdog / history worker shutdown |
| Integration tests `tests/integration/*` | composition, unauthenticated access on every route, idle no-network, rules wiring through `server.py`, history `live_loop` wiring, end-to-end flow incl. restart |

## 4. Verification run by the lead

| Command (repo root unless noted) | Result |
|---|---|
| `python -m unittest discover -s tests -t .` (after history merge, before end-to-end test) | Ran 487 tests, OK |
| `python -m unittest tests.integration.test_end_to_end -v` | OK |
| `python -m unittest discover -s tests -t .` repeated after the body-drain fix | OK, OK (2 consecutive runs) |
| `ui/`: `tsc -b` | pass |
| `ui/`: `oxlint` | 0 errors, 10 warnings (all in files that pre-date the upgrade; baseline counted the same way is 10) |
| `ui/`: `vite build` to a temp dir | builds; no fixture code in output; main chunk > 500 kB warning |
| `ui/`: `bun test` | 163 pass, 0 fail (pass 1) |
| Final full runs after QA fixes | PENDING |

Demonstrated with harmless fixtures (in-process server, fake transports, synthetic PE files), not with a browser:
explain success with a local model; rejection of a model answer citing invented evidence; rule severity unchanged by AI;
intel lookup sending nothing while outbound is disabled; queued job cancellation; sandbox start refused; restart keeps
data, marks unfinished jobs interrupted and invalidates pre-restart approvals; zero non-loopback connections throughout.

## 5. Setup and migration

- Requirements unchanged for the core: Windows, Python 3.10+ stdlib, PowerShell. No new runtime dependencies (Python or
  JS). The UI still builds with bun/Vite from the existing lockfile.
- Start as before: `Sentinel.cmd` (run as administrator for full visibility). The v1 database is created at
  `results/sentinel.db` (override with `SENTINEL_DATA_DIR`) and migrated automatically; the runner backs the database up
  before applying migrations. Existing `results/*.json` and `exclusions.json` are read unchanged.
- Rebuild the UI after updating: `cd ui && bun run build` (writes `ui/dist`, which `server.py` serves).
- Optional configuration, all off by default: Settings → network toggle (`network.outbound_enabled`), AI providers
  (local endpoint such as `http://127.0.0.1:11434/v1`, or HTTPS cloud with API key stored via DPAPI), intel provider keys,
  static tool paths (capa/FLOSS/DIE/YARA), Ghidra install path. Keys are never returned by the API.
- Rollback: stop Sentinel, restore the pre-upgrade files from git (`git checkout 884bc95 -- server.py ui/`), delete
  `results/sentinel.db*` if desired. Legacy data files are not modified by v1.

## 6. Disabled, gated or unverified (honest status)

| Capability | Status |
|---|---|
| Sandbox execution | **Disabled** (code constant `CONTAINMENT_VERIFIED = False`, production backends have no launch code, `sandbox.start` policy disabled). Release blockers RB-1..RB-6 and the independent verification procedure: `docs/api/sandbox.md`. |
| Binary upload / sample download / decompiled-code transfer | Disabled (`intel.binary_upload`, `ai.binary_transfer`, `deep.code_transfer`, `deep.reference_fetch`). |
| General web/vendor research | Unsupported (no search provider); reported, never fabricated. |
| New/refined detection predicates from proposals | Unsupported (legacy engine has no predicate language). |
| Provider APIs (VirusTotal, MalwareBazaar, URLhaus, AbuseIPDB, OpenAI-compatible) | Implemented from documentation, tested only with mocks **[unverified against live services]**. |
| capa / FLOSS / DIE / YARA / Ghidra | Adapters tested with mocked runners; tools not installed here **[unverified against real binaries]**. Ghidra export script not compiled. |
| Telemetry collectors (sandbox) | Not implemented (model only). |
| Browser/interactive UI behaviour | Not automated (environment rule); requires manual verification. |

## 7. Known limitations (from handoffs and review)

- Approval spent if the job queue is full right after consumption (intel, AI); user must approve again. Nothing is sent.
- Python threads cannot be killed: a non-cooperative job keeps its worker until it returns (tools run as killable
  subprocesses).
- No retention/purge for audit, evidence and job events beyond history's approval-gated cleanup; no VACUUM.
- Excluded *text* findings cannot be investigated from the UI (finding targets follow `module_detail`).
- Static analysis: tools and Authenticode read the file path (re-hashed after each step; a swap-and-restore inside the
  window is not ruled out); worker runs as the same user (no low-integrity token).
- Rule exceptions cover file-identity rules only (not text-module, msert, command-line or launcher rules); first match
  on a large executable hashes it once in the live loop.
- History records hashes only when a scan or artifact registration measured them; short-lived processes between
  snapshots are not inferred.

## 8. QA findings and fixes

PENDING (Agent 10 report `SENTINEL_QA_SECURITY_REPORT.md`).

## 9. Prioritised next steps

PENDING.
