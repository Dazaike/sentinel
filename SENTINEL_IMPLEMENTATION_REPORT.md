# Sentinel upgrade: implementation report

Lead engineer report for the agent-pack upgrade (`sentinel-agent-pack/sentinel-agent-pack/00_MASTER_PROMPT.md`).
The independent QA and security report is `SENTINEL_QA_SECURITY_REPORT.md` (Agent 10).

Everything stated as a result below was run or read by the lead unless attributed to an agent. Anything not observed is
marked **[unverified]**.

## 1. What exists now

Sentinel keeps its original single-process design: `server.py` (Python 3.10 stdlib `ThreadingHTTPServer`, 127.0.0.1:8765)
with the existing live monitoring, scan modules, deterministic rules and per-item exclusions, plus a new `/api/v1` API built
from the `sentinel/` package. Legacy endpoints and grading are unchanged. v1 is additive and isolated: if it fails to start,
`/api/v1/*` answers 503 `v1_unavailable` and the legacy dashboard keeps working.

| Package | Owner | Delivered | Default state |
|---|---|---|---|
| `sentinel/foundation` | Agent 1 | SQLite store with migrations and one pre-upgrade backup; HTTP layer (auth, Host/Origin/Sec-Fetch-Site, body limits, request IDs, error envelope, SSE + polling); job manager (light/heavy pools, cancel, timeout, partial results, lock-retry and reaper, restart → `interrupted`, never resumed); single-use session-bound approvals; action policy; audit log; artifact identity (SHA-256, path safety, re-verification); evidence, observations, analyses, investigations; DPAPI credential store; redaction; safe outbound transport (HTTPS-only, DNS validation and pinning, redirect re-validation, caps, audit); feature flags; legacy bridge | on |
| `sentinel/staticanalysis` | Agent 4 | Non-executing PE32/PE32+ parser in an isolated worker process (job object: memory, single process, UI limits, timeout, output cap); file locked against writes/deletes while tools and Authenticode read it; strings, indicators, capabilities; optional capa/FLOSS/DIE/YARA with pinned tool hashes | on; tools off until configured |
| `sentinel/intel` | Agent 3 | VirusTotal, MalwareBazaar, URLhaus, AbuseIPDB adapters; local reader of the last autoruns VirusTotal results; plain-text sources, cache with TTLs, contradictions kept; approval-bound lookups | local reader on; remote providers off until key + outbound toggle |
| `sentinel/ai` | Agent 2 | OpenAI-compatible providers (local vs cloud derived from the endpoint, no fallback); evidence-only context with injection separation and control-character stripping; cloud redaction and per-payload, per-operation approval; schema and citation validation; Explain, chat, Compare Models; estimates, budgets, cache, usage | local providers on; cloud needs outbound toggle + key + approval |
| `sentinel/rules` | Agent 5 | Stable IDs for every legacy rule; hash-scoped proposals; dry-run preview; approval-bound accept, reject, rollback, expiry; journal; `server.py` hooks. Four high-severity rules (`proc.signature_tampered`, `proc.system_name_path`, `proc.explorer_path`, `vt.detected`) are not exceptable | on (no exception exists until a user accepts one) |
| `sentinel/deep` | Agent 6 | Ghidra headless adapter (fixed export script, pinned launcher, verified copy of the sample), function storage, search and viewer; reference registration; artifact-vs-reference comparison | comparison and references on; Ghidra off until configured |
| `sentinel/sandbox` | Agent 7 | Read-only detection of Sandboxie-Plus and Windows Sandbox; fail-closed preflight; session state machine; approvals; telemetry model; reports | detection and preflight on; **execution disabled** |
| `sentinel/history` | Agent 9 | Live/module observation recorder; timeline, history, graph; baselines; watchlists; FP journal; detector health; rules and AI replay; Markdown/JSON/HTML export; storage view and approval-gated cleanup | on |
| `ui/` | Agent 8 | v1 client; Explain from processes, connections and findings; investigations and drawer (overview, evidence, research, static & deep, behavior, timeline, history, graph, rules, replay & export); AI chat, compare, usage; sandbox lab; baselines & watchlists; health & storage; settings (outbound toggle, AI providers, intel keys, tool paths); audit log | on |
| Lead | Lead | Contracts and ledger, composition root `sentinel/app.py`, all `server.py` wiring, integration fixes, integration tests | n/a |

API surface: 113 `/api/v1` routes (foundation 21, history 21, deep 15, ai 15, sandbox 13, rules 12, staticanalysis 9,
intel 7), counted from the composed router. Migrations: `1 foundation_core, 100 ai_core, 200 intel_core, 300 static_core,
400 rules_core, 500 deep_core, 600 sandbox_core, 700 history_core`. `server.py` diff against the baseline: 84 lines added,
7 changed, all additive hooks, plus page security headers.

## 2. How the work was organised

- The folder was **not** a git repository. The lead ran `git init`, added a root `.gitignore` (excludes `results/`,
  `tools/`, `ui.zip`, `ui/node_modules/`, `ui/dist/`, caches, `*.db*`) and committed the existing tree as baseline
  `884bc95`, so agents could use isolated worktrees and every change is reviewable. Nothing was pushed.
- Contracts: `docs/integration/LEDGER.md` (ownership, migration ranges, composition, API conventions, evidence vocabulary,
  action names, frozen endpoint shapes, decisions D1–D9). Per-package interfaces: `docs/api/*.md`. Handoffs:
  `docs/handoffs/AGENT_NN_*.md`.
- Each agent worked on its own branch in its own worktree under `C:/Users/user/sentinel-wt/` with exclusive file
  ownership. The lead reviewed and merged with `--no-ff`.
- Waves as specified: Wave 0 foundation; Wave 1 static, intel, AI, rules, frontend pass 1 (merged in that order after a
  reconciliation pass of the frontend against the real backends); Wave 2 sandbox, deep, history, frontend pass 2; Wave 3
  QA phase 1 (backend), phase 2 (UI), fix round 1 by the owning agents, QA phase 3 (re-verification), fix round 2
  (owners grouped into three sessions to save usage), QA phase 4 (narrow re-verification).
- Deviations, all recorded in the ledger:
  - Agents 7 and 9 started before static analysis and frontend pass 1 merged (no dependency on them).
  - The session was paused at the user's request because of usage; two agents (frontend pass 2, QA phase 1) were stopped
    mid-task. On resume, QA's finished but uncommitted phase 1 report was committed as is, and a fresh frontend session
    completed the uncommitted pass-2 work. An earlier frontend session had also stopped on an API rate limit.
  - Two fix agents wrote their first edits into the lead's main tree because their tool paths were relative. The lead
    verified the moved changes were identical, cleaned the main tree, and required absolute paths from then on.
  - The lead edited two QA-owned tests (`d6def7b`) to serve the legacy fallback page from a temporary folder: they
    assumed no built `ui/dist` exists, which became false once the lead rebuilt it. No assertion was changed.

## 3. Lead integration changes

| Change | Why |
|---|---|
| `server.py` v1 hook (`start_v1`, `v1_dispatch`) | additive, failure-isolated v1 |
| `server.py` rules hooks (`apply_live`, `active_flags`, `apply_module`) | accepted exceptions affect legacy grading (D8); identity when none exist |
| `server.py` history hooks (`record_live`, `record_live_error`, `record_module`) | non-blocking observation recording, no network |
| `server.py` QA-14: `v1_unavailable` carries `X-Request-Id`; QA-38: dashboard page sends CSP (`script-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`), `X-Frame-Options: DENY`, `nosniff`, `no-referrer` | contract and clickjacking defence |
| `LegacyBridge.module_raw` | rules preview and history need findings that exclusions hide |
| Loopback local AI not gated by the outbound toggle; Sentinel's own port refused as a provider | local is not egress |
| Cross-origin redirects keep only `Accept`/`Accept-Language`/`User-Agent` and never re-send a body | provider auth headers would have followed a redirect (found by Agent 3) |
| Light job pool 2 → 4 | AI and intel jobs are network-bound |
| Drain unread request bodies before early error replies | Windows reset early 401/403 replies (intermittent test failures) |
| `history.storage_cleanup` action; `App.close()` closes package services | history cleanup; clean shutdown |
| D9: a GET never causes egress (model discovery became a POST) | QA-24 |
| Intel API-key pattern rejects a trailing newline | found by the AI fix agent |
| `tests/integration/*` | composition, unauthenticated access on every route, idle no-network, rules wiring through `server.py`, history `live_loop` wiring, end-to-end flow with restart |

## 4. Verification run by the lead

| Command (repo root unless noted) | Result |
|---|---|
| `python -m unittest discover -s tests -t .` on final `main` (`40a946b`: all packages, integration and QA tests) | **Ran 839 tests, OK** |
| `ui/`: `tsc -b` | pass |
| `ui/`: `oxlint` | 0 errors, 10 warnings (all in files that pre-date the upgrade; same count as baseline) |
| `ui/`: `bun test` | **309 pass, 0 fail** (10 files, incl. QA's UI tests) |
| `ui/`: `vite build` (production `ui/dist` rebuilt from final `main`) | builds; main chunk 383 kB; no fixture code in the output |
| Redaction worst case after QA-53 (`Redactor.text` on 32k-char `a_…`, `1.…`, 36k `token_…`) | 0.025 s, 0.041 s, 0.026 s (was 23 s at 32k) |
| Live smoke (before fix round 2): copy of `server.py` + `sentinel/` + `ui/dist` in a temp folder, port 8799, normal monitoring loops running, not elevated | page served with CSP and `X-Frame-Options: DENY`; `/api/live` 267 processes, 119 connections, no error, ~4.4 ms per request; 9 modules; all 8 v1 packages ok; `/api/v1/health` without token 401; investigation created from a live process; history live hook active; timeline 5 items; sandbox `execution_enabled: false` for both backends (Sandboxie-Plus detected, unverified); network outbound disabled; 0 outbound audit rows; `/api/shutdown` stopped it |
| Live smoke restart on the same data | investigation persisted; no migration, no backup written; 0 outbound audit rows |

Demonstrated in integration tests with harmless fixtures (in-process server, fake transports, synthetic PE files):
Explain with a local model; rejection of a model answer citing invented evidence; rule severity unchanged by AI; intel
lookup sending nothing while outbound is disabled; queued job cancellation; sandbox start refused; restart keeps data,
marks unfinished jobs interrupted and invalidates pre-restart approvals; accepted rule exception suppresses only the
targeted hash, replayed approval refused, changed hash re-enables the rule, rollback restores byte-identical output;
no non-loopback connection at any point.

**Not verified:** interactive UI behaviour in a browser (automation is not allowed here; screenshots were not taken);
the scan modules (`/api/run/*`) in the smoke run; elevated mode.

## 5. QA results and fixes

QA phase 1 (backend) and phase 2 (UI) found **0 critical, 0 high, 10 medium, 27 low** findings (QA-01…QA-38; QA-07 was
merged into QA-22). The owners fixed all of them in fix round 1; each fix makes QA's own repro test pass:

| Owner | Findings fixed |
|---|---|
| Agent 1 foundation | QA-02 lock-error recovery (retry, reaper, 503 `db_busy`), QA-03/22/23 redaction, QA-10 safe `close_all`, QA-11 single pruned backup, QA-12 encoded token in URL, QA-13 deep JSON, QA-16 deep gates off by default, QA-17 session-scoped approvals, QA-19 origin-based redirect checks, QA-20 `fec0::/10`, QA-21 header/secret hygiene, QA-28 bidi in snapshots |
| Agent 2 AI | QA-15 approval bound to operation and targets, QA-21 key schema, QA-24 GET never egresses (D9), QA-29 bidi stripped from prompts |
| Agent 3 intel | QA-04 query allow-list in full-URL mode, QA-05 plain-text sources, QA-27 markdown link syntax neutralised |
| Agent 4 static (+6 deep) | QA-01 short write transactions, QA-31 entropy reads each byte once, QA-32/33 file locked during tools and Authenticode, QA-34/35 changed-artifact data marked |
| Agent 5 rules | QA-06 cross-investigation evidence, QA-08 hook faults contained, QA-09 hashing off the monitoring thread, QA-25 markup rejected, QA-26 redacted reasons |
| Agent 8 frontend | QA-37 direction-control characters shown visibly in all untrusted text |
| Agent 9 history | QA-10 recorder stop and join, QA-18 cleanup target, QA-28 bidi in exports, QA-30 TLD-wide wildcards |
| Lead | QA-14, QA-38 |

QA phase 3 re-verified fix round 1: 34 fixed, 3 partly fixed (leftovers refiled), and filed 14 new findings QA-39…QA-52
(3 medium: QA-41 redaction gaps, QA-47 `;jsessionid` path parameters, QA-52 rules hash cache trusting size and mtime;
11 low). The lead filed QA-53 (medium): redaction was quadratic on long crafted strings (23 s at 32k characters; a sample
controls its own command line). Fix round 2:

| Session | Findings fixed |
|---|---|
| Agent 1 foundation | QA-40 over-redaction, QA-41 redaction gaps (attached `curl -u`, camelCase names, Windows plaintext password forms), QA-42 IP before a full stop, QA-43 pruning never deletes the new backup, QA-53 linear-time redaction |
| Agents 2 + 3 AI and intel | QA-44 model-id anchors, QA-45 discovery cancel, QA-46 U+2028/2029 stripped; QA-47 path parameters dropped, QA-48 token-based secret-name matching, QA-49 sanitizer keeps non-tag text |
| Agents 5 + 9 + 8 | QA-51 redaction placeholders allowed in proposals, QA-52 hash cache keyed on file id + NTFS change time with 300 s expiry; QA-50 multi-label public-suffix wildcards rejected; QA-39 bidi controls marked in the Static tab input |

QA phase 4 (narrow re-verification on `40a946b`) verified QA-39…QA-53 fixed; its own adversarial redaction inputs at 64k
characters took at most 0.116 s and doubled linearly. **No QA finding is open; none was ever critical or high.** Two lows
are noted in the QA report without tests (marker text in an edited path field; the 300 s change-time window above).

Final gate (QA): ship legacy monitoring, v1 foundation, local AI, model discovery, static analysis, rules, history,
frontend and the sandbox read-only views; deep analysis where Ghidra is configured (unverified with a real Ghidra);
cloud AI and intel lookups ship disabled by default with per-transfer approval (review the exact preview); **sandbox
execution must stay disabled**. `SENTINEL_QA_SECURITY_REPORT.md` (Agent 10) is authoritative for finding status and the
release gate.

## 6. Setup and migration

- Requirements unchanged for the core: Windows, Python 3.10+ stdlib, PowerShell. No new runtime dependency (Python or JS).
- Start as before with `Sentinel.cmd` (run as administrator for full visibility). The v1 database is created at
  `results/sentinel.db` (override with `SENTINEL_DATA_DIR`) and migrated automatically; when an existing database needs
  migrating, one backup is written to `results/backups/` first (newest 3 kept). Existing `results/*.json` and
  `exclusions.json` are read unchanged.
- `ui/dist` has been rebuilt from the new source. After future source changes: `cd ui && bun run build`.
- Optional configuration, all off by default, in Settings: the network toggle (`network.outbound_enabled`); AI providers
  (local, e.g. `http://127.0.0.1:11434/v1`, or HTTPS cloud with an API key stored via DPAPI); intel provider keys;
  static tool paths (capa/FLOSS/DIE/YARA); Ghidra install path. Keys are never returned by the API.
- Rollback: stop Sentinel, run `git switch --detach 884bc95` (the pre-upgrade baseline; `git switch main` returns), then
  rebuild `ui/dist` with `cd ui && bun run build`; optionally delete `results/sentinel.db*` and `results/backups/`.
  Legacy data files are not modified by v1.
- Worktrees under `C:/Users/user/sentinel-wt/` and the `agent/*`, `fix/*` branches can be removed with
  `git worktree remove <path>` and `git branch -D <branch>` once you no longer want them for review.

## 7. Disabled, gated or unverified

| Capability | Status |
|---|---|
| Sandbox execution | **Disabled.** Code constant `CONTAINMENT_VERIFIED = False`, production backends contain no launch code, `sandbox.start` disabled in policy. Release blockers RB-1…RB-6 and the independent verification procedure: `docs/api/sandbox.md`. |
| Binary upload, sample download, decompiled-code transfer, official reference download | Disabled (`intel.binary_upload`, `ai.binary_transfer`, `deep.code_transfer`, `deep.reference_fetch`). |
| General web or vendor research | Unsupported (no search provider); reported, never fabricated. |
| New or refined detection predicates from proposals | Unsupported (the legacy engine has no predicate language). |
| VirusTotal, MalwareBazaar, URLhaus, AbuseIPDB, OpenAI-compatible APIs | Built from documentation, tested with mocks only **[unverified against live services]**. |
| capa, FLOSS, DIE, YARA, Ghidra | Adapters tested with mocked runners; tools not installed here **[unverified against real binaries]**; the Ghidra export script was never compiled. |
| Sandbox telemetry collectors | Not implemented (normalised model only). |
| Browser behaviour of the UI | Not tested (requires manual verification). |

## 8. Known limitations

- An approval is spent if the job queue is full right after it was consumed (intel, AI); approve again. Nothing is sent.
- Python threads can't be killed: a non-cooperative job keeps its worker until it returns. Tools run as killable
  subprocesses.
- No automatic retention for audit, evidence and job events beyond history's approval-gated cleanup; no VACUUM.
- Excluded text findings can't be investigated from the UI (finding targets follow `module_detail`).
- Static analysis: the file lock can be bypassed by kernel-mode or raw-disk writers; a sample opened for writing by
  another process blocks the job (`artifact_in_use`). The worker runs as the same user (no low-integrity token).
  Optional tool identity is checked by file name, then pinned by hash.
- Rule exceptions cover file-identity rules only; four high-severity rules can't be excepted (use a legacy exclusion
  deliberately). Markup characters (`<`, `>`) are refused in proposal text (except Sentinel's own redaction placeholders),
  so a rationale like "size > 1 MB" is rejected. Exceptions for files over 4 MiB, or beyond 32 new files per pass, take
  effect one or more live iterations later. The hash cache trusts size, mtime, file id and NTFS change time for up to
  300 s; a writer able to reset the change time stays excepted until the next re-hash. On FAT/exFAT files are re-hashed
  every time.
- History records hashes only when a scan or artifact registration measured them; processes between snapshots are not
  inferred. Watchlist wildcard checks use a small built-in public-suffix list, not the full list.
- Redaction is deliberately broad and can over-redact harmless values (e.g. `-HotKey F12`, `pageToken=`), and it is
  pattern-based, so unusual secret formats can still pass; the cloud transfer preview shows exactly what would leave.
- Some UI history screens learn the required approval by calling the action without an approval and expecting the
  server's refusal; this depends on those endpoints continuing to refuse before doing anything.
- Pre-existing, unchanged: legacy Host check ignores the port; legacy `GET /api/hash?path=` hashes any readable path for a
  token holder; the legacy single-file fallback page needs inline script (its CSP allows it, still no framing).

## 9. Prioritised next steps

1. Manual browser pass over the new screens (Explain, approvals, rules accept/rollback, export download, sandbox lab
   disabled state), on the rebuilt `ui/dist`.
2. Verify each enabled external integration once with your own keys on harmless data (one hash lookup per intel provider;
   one local model, then one cloud model with the transfer preview), and record what differs from the mocks.
3. Install and verify one optional tool at a time (Ghidra first: decompile a copy of a small signed system DLL and check
   the export header and end record).
4. Add retention for audit, evidence and job events, and a VACUUM step after cleanup.
5. Only if sandbox execution is wanted: run the independent verification procedure in `docs/api/sandbox.md` on a
   dedicated VM before changing `CONTAINMENT_VERIFIED`, and implement a collector first.
