# Agent 9 handoff — history, baseline, timeline and evidence correlation

Branch `agent/09-history`, worktree `C:/Users/user/sentinel-wt/a09`, base `35ac244` (Wave 2 ledger freeze).
Interface doc: `docs/api/history.md`.

## Scope

Delivered per work order `10_AGENT_09_HISTORY_CORRELATION.md` and ledger §8b (History block):

- Live observation recorder + server.py hooks (bounded queue, drop-and-count, 1 s min interval, per-identity
  last_seen throttle, single local-SQLite worker started in `init`), scan-result recorder (hook or lazy `module_raw`).
- Unified investigation timeline (evidence of every package + recorded observations + rules journal + reviews +
  replays + watchlist hits), UTC normalization, `at_quality`, collection gaps, conservative dedup, PID+creation-time
  identity, correlation labels.
- Identity history: first/last seen, file versions, hash changes, PID reuse, rule events, FP reviews, replays, hits.
- Versioned baselines (executables, services, scheduled tasks, autoruns, signatures, network), draft → approved via
  `history.baseline_approve`, compare (added/removed/changed/not_rechecked, hash/signature/version changes, stale
  legacy exclusions and unobserved rule exceptions), optional `history.baseline_diff` evidence.
- Bounded graph (ancestry + evidence) with provenance, observed_at, certainty, truncation.
- Watchlists (local hits only, retroactive matching), append-only FP review journal, detector health/coverage.
- Rules replay (legacy functions on stored evidence; no execution) and explicit AI replay through the AI package.
- Markdown/JSON/HTML reports (redacted by default; raw via `history.export_raw`), storage view + approval-gated cleanup.

## Files

- `sentinel/history/__init__.py` — `MIGRATIONS`, `init` (settings, service, binders, job type), `register`, `features`.
- `sentinel/history/migrations.py` — version 700 `history_core`.
- `sentinel/history/common.py` — timestamp normalization, identities, flag helpers.
- `sentinel/history/recorder.py` — `Recorder` (hot path + worker), scan item extraction, watchlist matching.
- `sentinel/history/hooks.py` — `record_live`, `record_live_error`, `record_module`, `recorder_for`.
- `sentinel/history/timeline.py` — subject resolution, timeline, identity history.
- `sentinel/history/graph.py` — bounded graph.
- `sentinel/history/baselines.py` — baselines, approval binder, compare, stale exclusions.
- `sentinel/history/replay.py` — rules/AI replay.
- `sentinel/history/export.py` — report builder/renderers, raw-export binder.
- `sentinel/history/service.py` — watchlists, FP journal, health, storage/cleanup (+ binder).
- `sentinel/history/routes.py` — 22 routes.
- `tests/history/` — `helpers.py`, `test_recorder.py`, `test_baselines.py`, `test_graph.py`, `test_replay.py`,
  `test_export.py`, `test_routes.py`, `test_performance.py`, `test_server_patch.py`.
- `docs/api/history.md`, this handoff.

## Interfaces & migrations

- Migration 700 `history_core` (tables `hist_process`, `hist_conn`, `hist_event`, `hist_file_version`, `hist_scan`,
  `hist_item`, `hist_coverage`, `hist_baseline`, `hist_baseline_compare`, `hist_watchlist`, `hist_watch_hit`,
  `hist_fp_review`, `hist_replay`, `hist_export`; immutability triggers on events, baselines, reviews, replays).
  FKs only to foundation `investigations`.
- Settings: `history.recording_enabled` (true), `history.throttle_s` (60), `history.retention_days` (90).
- Binders: `history.baseline_approve`, `history.export_raw`, `history.storage_cleanup`. Job type `history.replay_rules`.
- New IDs: `hev_`, `hwl_`, `whit_`, `hfp_`, `hbl_`, `hcmp_`, `hrp_`, `hexp_`, `hscan_`, `tl_…` (timeline item ids).
- Routes (ledger §8b, all shapes kept; added fields only): see `docs/api/history.md` §2. Extra routes beyond §8b:
  `GET /baselines/:id`, `GET /baselines/:id/items`, `GET /replays/:id`.

## Tests & results

Command (worktree root): `python -m unittest discover -s tests -t . -v`

- History only: `python -m unittest discover -s tests/history -t .` → 52 tests OK (~27 s incl. the 20 s performance test).
- Full suite: **305 tests, OK** in ~61 s (253 pre-existing tests unchanged and green + 52 history tests).

Acceptance coverage: PID reuse (`test_pid_reuse_creates_new_identity`), missing timestamps (`test_missing_timestamps`,
`TimestampTests`), duplicates (`test_duplicate_observations_and_throttle`, `test_timeline_dedup_is_conservative`),
updated file hash (`test_updated_file_hash`, baseline compare `hash_changed`), expired exclusion
(`test_expired_exclusion`, `test_stale_exclusions`), baseline draft/approve/compare with approval required and nothing
trusted (`test_baselines.py`), graph provenance/certainty/truncation (`test_graph.py`), replay without execution
(`subprocess.Popen`/`run`/`os.system` patched to fail; originals' digests unchanged; immutable replay rows), AI replay
through the AI package with a local mock provider, export safety (HTML tag/attribute allowlist via `HTMLParser`, CSP,
escaped `<script>`, `javascript:` and Markdown link/image/autolink payloads, JSON without `<>`; no transport/resolver
calls), hook < 1 ms p99 under load and drop-when-full without blocking (single and 4 concurrent callers), idle app with
all merged packages makes no outbound calls, server.py patch anchors apply and compile. Performance numbers:
`docs/api/history.md` §11.

## Integration steps (lead)

1. Merge the branch; add `"sentinel.history"` to `sentinel/app.py` `DEFAULT_PACKAGES` (after `"sentinel.rules"`;
   history only reads rules/AI through `ctx.services` at request time, so order is not critical):
   `DEFAULT_PACKAGES = ("sentinel.intel", "sentinel.ai", "sentinel.rules", …, "sentinel.history")`.
2. `history.storage_cleanup` must exist in foundation `DEFAULT_ACTIONS` (lead added it on main after `1a4289a`).
   Production `init` registers its binder and assumes the action exists; `tests/history/helpers.py` defines it only
   when missing so the tests pass on both bases. Please add it to ledger §7.
3. Apply the server.py patch in `docs/api/history.md` §9 (three insertions: import block, `live_loop` publish + error
   branch, `run_module` end). `tests/history/test_server_patch.py` verifies the anchors; after applying it, that test
   will fail on "anchor not found exactly once" only if applied twice — update/remove it then (or I can convert it into
   an assertion that the wiring is present).
4. Suggested integration test (tests/integration, lead-owned): build `LegacyServer` + `V1` with history, call
   `server.record_live(server.V1, procs, conns, ts)` with fixture rows and check `GET /api/v1/detectors/health`
   `hooks.live == true`.

## Proposed foundation change (not required)

`App.close()` has no package hook, so the recorder worker detects shutdown through `ctx.jobs._stopping` (private).
Proposal: `App.close()` calls an optional `shutdown(ctx)` exported by each package before `jobs.shutdown`; history
would then call `recorder.stop()`. The worker is a daemon thread and closes its SQLite connection after every item,
so the current approach is safe; it just reads a private attribute.

## Unresolved questions

- Should `GET /investigations/:id/timeline` also accept `?kind=`/`?relation=` filters for the UI? Easy to add.
- Baseline scope `services`/`scheduled_tasks` relies on autoruns categories and persistence/tasks text sections; a
  structured services/tasks collector does not exist in legacy code.
- Agent 8: the UI should poll `GET /watchlists/hits?after=` for local notifications and show `hooks.live == false` from
  `/detectors/health` as "history recording not wired".

## Security implications

- No new outbound path; package code never calls `ctx.outbound`, sockets, DNS or subprocess. AI replay uses the AI
  package's public methods and gates (cloud ⇒ `network.outbound_enabled` + key + `ai.cloud_transfer` approval).
- The hook is non-blocking and never raises into `live_loop`; worker failures are counted (`stats.errors`).
- Recorded data contains local paths, command-line-derived names, hosts; it stays in the local DB. Reports are
  redacted by default; raw requires an approval bound to the evidence bundle digest and format.
- HTML reports: escaped text only, strict CSP (no scripts, no network), no links. Markdown: fully escaped.
- Baselines/reviews/watchlists cannot change grading, exclusions or rules. Cleanup deletes only recorded history,
  needs an approval bound to the exact row counts, and is audited.
- Audit category `system` is used for history admin actions (foundation has no `history` category).

## Not implemented

- Filling gaps or inferring short-lived processes between snapshots (by design).
- Hashing running images (by design: no file hashing in the loop); hashes come from scans/artifacts only.
- Sandbox event ingestion beyond generic `sandbox.report` evidence rows (sandbox execution is disabled in this release).
- VACUUM after cleanup (file does not shrink).
- Rule revision at capture time for pre-existing evidence (not recorded by the foundation snapshot).
