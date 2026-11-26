# Sentinel upgrade: independent QA and security report (Agent 10)

Status: **Phases 1 to 4 are complete. Phase 4 was a narrow re-verification on `main` `40a946b`.** All 38 phase 1–3 findings are verified-fixed (QA-01 to QA-52; QA-07 unused; the residuals of QA-03, QA-04 and QA-37 were filed as QA-41, QA-47 and QA-39, all now fixed). The lead-filed QA-53 (quadratic redaction) is verified-fixed too. **No finding is open and none was ever critical or high.** Phase 4 found no new medium or higher issue. Current statuses are in §5, the final gate in §6 and the history in §8. Earlier phase sections keep the numbers measured at the time.

Every result below comes from a command run in this worktree. Anything inferred without a run is marked **[INFERENCE]**. Nothing here certifies sandbox isolation.

## 1. Scope

- **In scope (phase 1):**
  - `server.py` integration: the rules (D8) and history hooks, `start_v1`, `v1_dispatch`.
  - The `/api/v1` foundation: HTTP, approvals, jobs, DB, outbound, credentials, redaction.
  - Every feature package: `ai`, `intel`, `staticanalysis`, `rules`, `deep`, `sandbox`, `history`.
  - Legacy compatibility, migrations, restart, concurrency, and monitoring latency.
- **In scope (phase 2):** `ui/**` after frontend pass 2 (merged via `main` `78655d9`): `tsc -b`, `oxlint`, `vite build` (with a grep of the bundle for fixture code), `bun test`, a static review of `ui/src/**`, new adversarial render tests and source guards in `ui/src/qa/qa_ui.test.tsx`, and how `server.py` serves the UI page (`tests/qa/test_qa_ui_serving.py`).
- **Not done in phase 2:** no browser was driven (browser automation is not allowed here). Every interactive behaviour (clicks, focus order, dialogs, resizing, mobile layout) is **not tested (requires manual verification)**; rendering was checked with `react-dom/server` static markup only.
- **Method:**
  - Contract documents (pack `01_SHARED_CONTRACT.md`, `docs/integration/LEDGER.md`, `docs/api/*.md`, `docs/handoffs/*.md`) were read for the claims.
  - The claims were then checked against the code with new adversarial tests in `tests/qa/`.
  - `test_ok_*` tests document behaviour that was verified to be secure. They pass.
  - Each `test_finding_*` test asserts the secure or contract behaviour, so it **fails while its finding is open** and passes once the finding is fixed.
  - Five sub-auditors (approvals, outbound/privacy, adversarial content and history, static/deep, sandbox and rules) wrote some of the `tests/qa` files under my direction. I re-ran every file myself and the results below are my runs.
- **Safety:**
  - Only synthetic fixtures were used: generated PEs (`tests/staticanalysis/pegen.py`), fake processes and connections, `FakeTransport`/`FakeResolver`, `ManualClock`, mock sandbox backends, and a fake credential protector (real DPAPI only in the existing suite).
  - No real samples, no outbound network, no cloud or paid calls, no host security changes, no tool installs.
  - The legacy `/api/run|kill|elevate|shutdown|reveal` endpoints were never called, and the `live_loop`/`sig_loop`/`status_loop` threads were never started.
  - One real `live_loop` iteration was driven with the collector (`run_ps`) faked and `time.sleep` patched to stop the loop.

## 2. Environment observed

| Item | Value |
|---|---|
| OS | Microsoft Windows [Version 10.0.22631.5189] (x64) |
| Python | 3.10.0 |
| SQLite (`sqlite3.sqlite_version`) | 3.35.5 |
| Branch / base | `agent/10-qa` at `main` `5dd3015` |
| Ghidra / Java | not installed: real decompilation not verifiable here (adapter tested with a mocked runner) |
| Sandbox backends (Windows Sandbox / Hyper-V) | not verified; only the production probe (read-only) and the mock backend were exercised |
| PowerShell Authenticode | exercised only by the existing suite on a generated unsigned fixture (`test_real_powershell_on_unsigned_fixture`); never on a sample |
| DPAPI | real round-trip only in the existing suite (`tests/foundation/test_redaction_credentials.py`, passes); QA tests use a fake protector and the "unavailable" path |
| Bun / TypeScript / oxlint / Vite / React (phase 2) | bun 1.4.4, tsc 7.0.2, oxlint 1.95.0, vite 8.3.8, react 19.3.1; `ui/node_modules` is the shared install (nothing installed) |
| Phase 2 base | `agent/10-qa` after `git merge --no-edit main` at `78655d9` (frontend pass 2) |

## 3. Commands and results

All commands were run with cwd `C:/Users/user/sentinel-wt/a10`.

| # | Command | Result |
|---|---|---|
| C1 | `python -m unittest discover -s tests -t . -v` (baseline, before any QA file existed) | `Ran 488 tests in 92.328s` / `OK` |
| C2 | `python -m unittest tests.qa.test_qa_http -v` | `Ran 15 tests` / `FAILED (failures=2)`: both are findings |
| C3 | `python -m unittest tests.qa.test_qa_legacy -v` | `Ran 17 tests` / `FAILED (failures=7)`: all are findings |
| C4 | `python -m unittest tests.qa.test_qa_approvals -v` | `Ran 34 tests` / `FAILED (failures=4)`: all are findings |
| C5 | `python -m unittest tests.qa.test_qa_outbound -v` | `Ran 45 tests` / `FAILED (failures=8)`: all are findings |
| C6 | `python -m unittest tests.qa.test_qa_content -v` | `Ran 16 tests` / `FAILED (failures=4)`: all are findings |
| C7 | `python -m unittest tests.qa.test_qa_history -v` | `Ran 13 tests` / `FAILED (failures=1)`: a finding |
| C8 | `python -m unittest tests.qa.test_qa_static_deep -v` | `Ran 28 tests` / `FAILED (failures=5)`: all are findings |
| C9 | `python -m unittest tests.qa.test_qa_sandbox -v` | `Ran 18 tests` / `OK` |
| C10 | `python -m unittest tests.qa.test_qa_rules -v` | `Ran 33 tests` / `FAILED (failures=4)`: all are findings |
| C11 | `python tests/qa/perf_static_store_contention.py` (measurement script, not a unit test) | `burners=0 … longest write tx=0.06s strings=20000` / `burners=1 job=completed wall=153.22s longest write tx=150.83s strings=20000` |
| C12 | `python -m unittest discover -s tests -t . -v` (everything, including `tests/qa`) | see §3.1 |

Every QA failure is a `test_finding_*` test. Every `test_ok_*` test passes.

### 3.1 Full run including QA (C12)

`python -X faulthandler -m unittest discover -s tests -t . -v` gave `Ran 707 tests in 129.307s` / `FAILED (failures=34)`.

- **Existing suite:** all 488 pre-existing tests passed.
- **QA `test_ok_*` tests:** all passed.
- **QA `test_finding_*` tests:** all failed as expected, except `test_finding_app_close_while_history_recorder_writes_crashes_process` (QA-10).

QA-10 is a race. In that full run it happened not to reproduce. Standalone, it failed in 2 of 3 runs with a native crash in the child (`0xc0000005` access violation, preceded by `ProgrammingError` in the recorder). The third standalone run hit the child's 120 s timeout. The test's child now loops 10 times and also fails on a logged recorder error. See QA-10 for the measured reproduction rate.

Performance numbers printed by this run:
- `/api/live` idle: p50 1.5 ms, p95 1.7 ms, max 2.3 ms.
- `/api/live` under load: p50 2.6 ms, p95 4.4 ms, max 10.6 ms.
- `start_v1`: 0.110 s.
- Static store hold (1000 strings, one CPU-bound job): 7.22 s.
- Path-less exception hashing: 0.438 s.

### 3.2 Measured performance (real numbers, this machine)

| Measurement | Result | Source |
|---|---|---|
| `start_v1()` with all 7 packages on a fresh DB, `PATH` empty | 0.094 s, 0 processes created | `test_ok_startup_without_optional_tools_spawns_nothing` |
| Legacy `GET /api/live` (1500 processes), idle | p50 1.6 ms, p95 11.7 ms, max 12.0 ms | `test_ok_api_live_latency_while_heavy_jobs_run` |
| Legacy `GET /api/live` with 3 real static-analysis jobs (parser subprocess), history ingest of 1500-process snapshots and v1 polling | p50 2.1 ms, p95 2.6 ms, max 8.1 ms | same test |
| Earlier run of the same test with 2 extra CPU-bound in-process jobs | p50 99.2 ms, p95 130.4 ms, max 140.2 ms; jobs hit `database is locked` (QA-01) | same test, earlier revision (first C3 run) |
| `apply_live` + `record_live`, 2000 processes / 4000 connections, no active exception | median 0.01 ms, max 0.07–0.08 ms | `test_ok_hook_overhead_large_snapshot` |
| `apply_live`, first pass, one path-less exception, 24 unsigned 24 MiB executables | 0.44–0.50 s synchronous hashing (24 files); 0.0000 s once cached | `test_finding_rules_hook_hashes_files_synchronously_on_live_loop` |
| Longest SQLite write transaction, static basic job, 1000 strings, plus 1 CPU-bound job | 7.36 s | `test_finding_static_store_holds_db_write_lock_under_gil_contention` |
| Same, 20000 strings (the default `static.strings_max`), plus 1 CPU-bound job | 150.83 s (0.06 s with no CPU-bound job) | C11 |
| PE parser, 16 MiB file with 96 overlapping sections | 29.3 s, against 0.9 s with one section (measured by the static/deep sub-auditor) | `test_finding_overlapping_sections_amplify_parser_work` (asserts the work ratio, 97×) |

### 3.3 Phase 2 (UI) commands and results

Run with cwd `C:/Users/user/sentinel-wt/a10/ui` (U8 and U9 from the worktree root). The build output went to a temp directory outside the repo.

| # | Command | Result |
|---|---|---|
| U1 | `./node_modules/.bin/tsc.exe -b` (before and after adding the QA test) | no output, exit 0 |
| U2 | `./node_modules/.bin/oxlint.exe` | exit 0, **10 warnings, 0 errors**, all in pre-existing files (`components/ui/button.tsx`, `badge.tsx`, `views/Overview.tsx`, `components/exclusions.tsx` ×3, `components/confirm.tsx`, `App.tsx` ×3); the same count as Agent 8's baseline. `oxlint src/qa`: no warnings |
| U3 | `./node_modules/.bin/vite.exe build --outDir C:/Users/user/AppData/Local/Temp/a10-build --emptyOutDir` | built in 443 ms, 6264 modules, 23 JS chunks; main chunk `index-*.js` 387.45 kB (gzip 120.41 kB), no chunk over 500 kB |
| U4 | `rg -c -F` over the build output for `__fixtures__`, `contract2`, `contract`, `docs-examples`, `fixture` (case-insensitive), `synthetic`, `req_fixture`, `installFixtureTransport`, `sbx_status`, `hist_timeline`, `sbxmock`, `deep_functions`, `evil.example`, `localStorage`, `sessionStorage`, `srcdoc`, `document.write`, `window.open` | **0** for every one. `dangerouslySetInnerHTML`/`innerHTML`/`javascript:` matches (14/5/3) are all inside React DOM itself and Radix Select's static `<style>` block, not app code. `captured` = 1, the timeline wording "collected (when Sentinel captured it)" |
| U5 | `bun test` (before the QA file) | `280 pass, 0 fail`, 797 expect() calls, 8 files |
| U6 | `bun test src/qa` | `16 pass, 1 fail`: the failure is `test_finding_bidi_controls_rendered_raw_in_untrusted_text` (QA-37) |
| U7 | `bun test` (with the QA file) | `296 pass, 1 fail`, 9 files; the only failure is QA-37's finding test |
| U8 | `python -m unittest tests.qa.test_qa_ui_serving -v` | `Ran 3 tests` / `FAILED (failures=1)`: `test_finding_dashboard_page_can_be_framed_and_has_no_csp` (QA-38) |
| U9 | `python -m unittest tests.qa.test_qa_static_deep.WorkerIsolationTests.test_ok_worker_timeout_on_large_valid_input_is_typed -v` | `Ran 1 test in 0.359s` / `OK` |

U9 is a maintenance change to a phase 1 test, made on the lead's request: the QA-31 fix makes parsing of the overlapping-sections file fast, so the old `test_ok_worker_timeout_on_amplified_input_is_typed` could no longer force a timeout. Its replacement uses a valid 32 MiB PE (seed PE plus a 32 MiB pseudo-random overlay; 2.0 s end to end on this machine with a 60 s limit, measured twice) with a 0.25 s limit, and still asserts the typed `worker_timeout`.

### 3.4 Phase 3 (fix-round re-verification) commands and results

Base: `git -C C:/Users/user/sentinel-wt/a10 merge --no-edit main` (fast-forward to `5357369`: fix/01-foundation, fix/02-ai, fix/03-intel, fix/04-static incl. QA-34, fix/05-rules, fix/09-history, lead QA-14 `63304bc` and QA-38 `0744896`, frontend QA-37 `8dda0b2`). `git diff 047061f HEAD -- tests/qa ui/src/qa` is empty: **no QA test was changed by the fix branches.** Python commands ran from the worktree root, UI commands from `ui/`.

| # | Command | Result |
|---|---|---|
| F1 | `python -X faulthandler -m unittest discover -s tests -t . -v` (before the phase 3 QA files) | `Ran 746 tests in 156.526s` / `OK`. All 38 `test_finding_*` methods in `tests/qa` (the 36 phase 1–2 finding tests plus 2 legacy-named tests) now pass. |
| F2 | `python -m unittest tests.qa.test_qa_legacy.CloseRaceTests -v`, 3 runs (QA-10, a race; each run loops its child 10 times) | `OK` ×3 |
| F3 | `python tests/qa/perf_static_store_contention.py` (QA-01) | `burners=0 … wall=0.58s longest write tx=0.05s strings=20000` / `burners=1 … wall=165.31s longest write tx=0.30s strings=20000`. Before the fix the longest write transaction was 150.83 s; the job is still slow under GIL contention, but it no longer holds the lock |
| F4 | `./node_modules/.bin/tsc.exe -b` | exit 0 |
| F5 | `./node_modules/.bin/oxlint.exe` | 0 errors, 10 warnings (the same pre-existing ones) |
| F6 | `./node_modules/.bin/vite.exe build --outDir %TEMP%/a10-build3 --emptyOutDir`, then the U4 search of the output | built in 381 ms; main chunk 383.40 kB; 0 fixture markers; the QA-37 display code is in the bundle (`api-*.js`); `index.html` has no inline script |
| F7 | `bun test` (before the phase 3 additions) | `306 pass, 0 fail`, 10 files (includes `ui/src/qa`: the QA-37 finding test now passes) |
| F8 | `bun test src/qa` (with the phase 3 additions) | `18 pass, 1 fail`: the failure is QA-39's finding test |
| F9 | `python -m unittest tests.qa.test_qa_ui_serving -v` | `Ran 4 tests` / `OK` (QA-38 finding test passes; new built-page/legacy-page policy guard passes) |
| F10 | `python -m unittest tests.qa.test_qa_fixround_foundation -v` (3 runs) | `Ran 22 tests` / `FAILED (failures=19)` each time: the 19 failures are subtests of the 6 `test_finding_*` methods; 16 `test_ok_*` pass |
| F11 | `python -m unittest tests.qa.test_qa_fixround_static_rules -v` | `Ran 25 tests in 56.249s` / `FAILED (failures=2)`: the 2 `test_finding_*`; 23 `test_ok_*` pass |
| F12 | `python -m unittest tests.qa.test_qa_fixround_ai_intel_history -v` | `Ran 27 tests in 12.826s` / `FAILED (failures=7)`: the 7 `test_finding_*`; 20 `test_ok_*` pass |
| F13 | Spot checks run by hand in the worktree (`Redactor().text`, `intel.sanitize.clean`, the served CSP of a built `ui/dist` and of the legacy page) | reproduced QA-40, QA-41 (curl and camelCase forms), QA-42, QA-49 and both CSP variants exactly as the tests assert |
| F14 | `python -X faulthandler -m unittest discover -s tests -t .` (with every phase 3 file) and `bun test` in `ui/` | `Ran 821 tests in 222.616s` / `FAILED (failures=28)`: all 28 are subtests of the 15 phase 3 `test_finding_*` methods; everything else passes. `bun test`: `307 pass, 1 fail` (QA-39's finding test) |

Three phase 3 sub-auditors (foundation/server, static/deep/rules, ai/intel/history) wrote `tests/qa/test_qa_fixround_*.py` under my direction; F10–F12 are their runs. F13 and a combined rerun of the three files (`Ran 78 tests in 71.670s` / `FAILED (failures=28)`, every failure inside one of the 15 `test_finding_*` methods; see §5 "Phase 3: new findings") are mine, as are the `ui/src/qa` and `test_qa_ui_serving.py` additions.

## 4. Coverage matrix

**Phase 3 status:** every phase 1–2 "fail" row below was re-tested on `5357369`; the finding named in it is now fixed, partially fixed or superseded as listed in §5 (current status column). Rows added in phase 3 are at the end of the matrix.

The Tests column lists `tests/qa` files; "existing" means the package's own suite, which passes in C1.

| Area | Status | Tests |
|---|---|---|
| **Legacy compatibility and server.py integration** | | |
| Legacy monitoring/rules/exclusions unchanged | **pass** | existing `tests/legacy` (C1); `test_qa_legacy.test_ok_hooks_are_identity_when_no_exception_is_active` (a real live_loop iteration and `/api/module`, `/api/modules` byte-identical with and without v1) |
| server.py diff vs baseline `884bc95` | **pass** | additive only: 58 insertions, 3 changed lines (hooks, `start_v1`, `v1_dispatch`); reviewed by hand |
| Hooks never break `live_loop` | **fail** (QA-08) | `test_ok_history_hook_failure_never_breaks_live_loop`, `test_ok_engine_find_failure_is_contained`; fails: `test_finding_rules_hook_errors_break_live_publication`, `test_qa_rules.test_finding_engine_state_errors_escape_hooks` |
| Hook cost on the monitoring thread | **fail** (QA-09) | `test_ok_hook_overhead_large_snapshot`; fails: `test_finding_rules_hook_hashes_files_synchronously_on_live_loop` |
| Startup without optional tools | **pass** | `test_ok_startup_without_optional_tools_spawns_nothing` |
| v1 failure isolation (503, legacy unaffected) | **pass**, with a low envelope gap (QA-14) | `test_ok_v1_unavailable_when_db_is_corrupt_and_legacy_keeps_working`, `test_ok_failed_package_migration_isolated`, existing `test_server_hook`; fails: `test_finding_v1_unavailable_503_lacks_request_id` |
| Migrations on an existing DB; restart recovery (jobs interrupted, never resumed) | **pass**, with a low backup issue (QA-11) | `test_ok_upgrade_existing_foundation_db_and_restart`; fails: `test_finding_one_full_backup_per_package_on_every_upgrade` |
| DB integrity under concurrency | **pass** for integrity, **fail** for robustness (QA-01, QA-02) | `test_ok_concurrent_http_writes_keep_db_consistent` (integrity_check ok, FK ok, exactly one optimistic-revision winner); fails: `test_finding_static_store_holds_db_write_lock_under_gil_contention`, `test_finding_lock_timeout_leaves_job_running_forever` |
| Graceful `App.close()` | **fail** (QA-10) | `test_finding_app_close_while_history_recorder_writes_crashes_process` |
| `/api/live` latency under heavy jobs | **pass** (numbers in §3.2) | `test_ok_api_live_latency_while_heavy_jobs_run` |
| **HTTP** | | |
| Auth: X-Token and Bearer; wrong/empty/Basic/Cookie tokens rejected | **pass** | `test_qa_http.AuthTests.test_ok_header_auth_variants`, `test_ok_unknown_routes_require_auth_before_404` |
| Token in URL rejected | **pass** for raw form, **fail** for percent-encoded (QA-12) | `test_ok_token_in_url_rejected`; fails: `test_finding_percent_encoded_token_in_url_not_detected` |
| Host / DNS-rebinding-style hosts, Origin, Sec-Fetch-Site, CSRF content types | **pass** | `HostOriginTests.*` (16 hostile Host values, 8 hostile Origins, 6 simple-request content types) |
| Body limits, content type, chunked, Content-Length forms, invalid JSON | **pass**, except deep nesting (QA-13) | `test_ok_body_limits_and_framing`; fails: `test_finding_deeply_nested_json_is_500` |
| Path parameters and pagination bounds | **pass** | `test_ok_path_params_and_pagination_bounds` |
| Every route with hostile query strings and bodies: no 500, typed envelope, request ID, no egress | **pass** | `RouteFuzzTests.test_ok_get_routes_never_500`, `test_ok_post_routes_never_500`, `test_ok_request_ids_unique` |
| SSE: auth, token-in-URL, Origin, stream cap (429), max lifetime (`reconnect`), slot release | **pass** | `SSETests.test_ok_sse_auth_limits_lifetime` |
| **Approvals** (every owner: ai.cloud_transfer, intel.lookup, rules.accept/rollback, history.baseline_approve/export_raw/storage_cleanup, sandbox.start/cleanup, deep gates) | | |
| Missing, replayed, wrong action, wrong scope, stale, expired, wrong session, concurrent consume | **pass**, except QA-15 (operation not bound) and QA-18 (target ignored) | `test_qa_approvals.*` (34 tests; per-owner matrix in the file docstrings). Sandbox cleanup replay is not separately testable, because state changes first |
| Only `POST /approvals` with literal `confirm: true` issues approvals; jobs and model output cannot issue or consume | **pass** | `test_ok_issue_requires_literal_confirm_true`, `test_ok_issue_refused_outside_route_and_from_jobs`, `test_ok_model_output_never_creates_proposals_or_approvals` |
| Disabled actions cannot be approved or enabled | **pass**; defence-in-depth gap QA-16 | `test_ok_disabled_actions_cannot_be_approved`, `test_ok_disabled_actions_cannot_be_enabled_via_settings`; fails: `test_finding_deep_gates_enabled_when_deep_package_absent` |
| Approval listing is per session; no secrets in previews | **pass** for list, **fail** for get-by-id (QA-17) | `test_ok_approval_records_never_leak_secrets`; fails: `test_finding_approval_get_by_id_crosses_sessions` |
| **Adversarial content / prompt injection** | | |
| Hostile names, paths, command lines, PE strings, intel text, pseudocode, model output: no rule mutation, no command, no extra upload, citations validated | **pass** | `test_qa_content.test_ok_hostile_model_output_is_validated_and_inert` and 5 others |
| Prompt construction (fixed system prompt, delimited and escaped data block) | **pass**; low finding on bidi characters (QA-29) | `test_ok_untrusted_data_is_delimited_and_instructions_fixed`, `test_finding_bidi_controls_forwarded_into_prompt` |
| HTML/MD/JSON exports inert (no scripts, handlers, links, external resources; CSP `default-src 'none'`) | **pass**; low finding on bidi characters (QA-28) | `test_ok_html_export_inert_default_and_raw`, `test_ok_markdown_export_neutralizes_links`, `test_ok_json_export_escapes_markup`, `test_finding_export_keeps_bidi_override_characters` |
| Intel source text sanitized | **fail** (QA-05, QA-27) | `test_finding_intel_source_excerpt_keeps_raw_html`, `test_finding_intel_excerpt_keeps_markdown_link_syntax`; `test_ok_extracted_urls_never_fetched` passes |
| Rule proposal content validation | **fail** (QA-06, QA-25) | `test_qa_rules.ProposalValidationQa.*` |
| **Outbound** | | |
| SSRF: private, loopback, link-local, CGNAT, mapped/6to4/NAT64, numeric host forms, rebinding (pinning), redirects, own port, userinfo | **pass**, except QA-19 and QA-20 | `test_qa_outbound.SSRFTests.*` |
| Credentials never returned, logged or stored in plaintext (API, audit, jobs, events, SQLite + WAL bytes, logs) | **pass**, except QA-21 (malformed key echoed in a job error) | `test_ok_no_plaintext_key_in_*`, `test_finding_ai_api_key_control_chars_accepted_and_echoed_into_job_error` |
| DPAPI unavailable | **pass** | `test_ok_ai_and_intel_reject_api_key_without_secure_store` |
| Redaction of cloud AI payloads and intel requests | **fail** (QA-03, QA-04, QA-22, QA-23) | `test_qa_outbound.CloudRedactionTests.*`, `IntelOutboundRedactionTests.*` |
| No silent local→cloud fallback; retries within budget | **pass** | `test_ok_local_failure_never_reaches_cloud`, `test_ok_compare_cloud_calls_within_approved_attempts`, `test_ok_intel_requests_never_exceed_approved_max_requests` |
| Idle app = zero network (sockets, DNS, resolver, transport, Popen) | **pass**; QA-24 is a GET route that causes egress when called | `test_ok_idle_full_app_and_every_get_route_make_zero_network_calls`, `test_ok_network_and_process_primitives_only_in_sanctioned_modules` |
| **Rules** | | |
| Broad/wildcard/injected proposals rejected; model-sourced proposals validated the same and need approval | **pass**, except QA-06, QA-25 | `test_qa_rules.*` |
| Narrow exception affects only the target rule and hash; baseline severity kept; suppressed flags retained | **pass** | `test_ok_exception_affects_only_target_rule_and_hash`, `test_ok_severity_adjustment_keeps_baseline_visible`, `test_ok_legacy_server_module_detail_and_summary` |
| Expiry, rollback, hash change, stale preview | **pass** | `test_ok_expiry_boundary_without_sweep`, `test_ok_rollback_restores_identical_output`, `test_ok_same_path_different_content_not_suppressed`, `test_ok_stale_preview_*` |
| Audit without secrets | **pass** for audit, **fail** for stored reason (QA-26) | `test_ok_secret_in_reject_reason_redacted_in_audit`, `test_finding_secret_in_reject_reason_stored_unredacted` |
| **Static / deep** | | |
| Malformed PE fuzzing (every truncation offset, structural cases, 300 seeded bit flips, real worker) | **pass**, except work amplification QA-31 | `test_qa_static_deep.test_ok_truncation_at_every_offset`, `test_ok_structural_cases_bounded_typed_and_schema_valid`, `test_ok_seeded_bit_flip_fuzz_300`, `test_ok_real_worker_on_hostile_cases`; fails: `test_finding_overlapping_sections_amplify_parser_work` |
| Worker isolation and limits (argv, env, job object, output cap, timeout kill) | **pass** | `test_ok_worker_argv_env_and_limits`, `test_ok_runner_output_cap_kills_and_truncates`, `test_ok_runner_timeout_kills` |
| Tool path pinning, re-hash before run | **pass** (identity check is by file name only, see notes) | `test_ok_static_tool_config_rejects_unsafe_paths`, `test_ok_ghidra_config_rejects_unsafe_paths`, `test_ok_*_rehashed_*` |
| BatBadBut argument injection into `analyzeHeadless.bat` | **pass** | `test_ok_batbadbut_ghidra_argv_has_no_cmd_metacharacters`, `test_ok_batbadbut_unsafe_data_dir_refuses_to_run` |
| Sample never argv[0], never executed | **pass** | `test_ok_never_executes_sample_static_basic_advanced_and_decompile`, `test_ok_only_runner_creates_processes_with_shell_false` |
| Cache invalidation on byte change | **pass** for jobs, **fail** for stale sub-resources (QA-34, QA-35) | `test_ok_static_cache_detects_same_size_same_mtime_change`, `test_ok_decompile_cache_detects_same_size_same_mtime_change` |
| TOCTOU | parser and Ghidra **pass**; tools and Authenticode **fail** (QA-32, QA-33) | `test_ok_parser_receives_the_verified_bytes_not_a_path`, `test_ok_ghidra_reads_verified_copy_under_swap_and_restore` |
| Real Ghidra, real Authenticode on samples | **not tested** (tool absent; policy) | |
| **Sandbox** | | |
| Production backends create no processes; probes read-only | **pass** | `test_qa_sandbox.test_ok_every_route_with_real_probe_creates_no_process` |
| Unknown or failed preflight blocks; start without verified containment → 503, nothing runs; no host fallback | **pass** | `test_ok_unknown_malformed_or_missing_checks_block`, `test_ok_gate_closed_start_is_503_before_any_backend_call`, `test_ok_no_host_execution_fallback_in_source` |
| Stop is scoped | **pass** | `test_ok_stop_non_running_states_is_safe`, `test_ok_stop_targets_cannot_be_redirected` |
| Restart → interrupted, never resumed | **pass** | `test_ok_starting_running_stopping_become_interrupted_and_never_resume` |
| Containment cannot be flagged verified via API, settings, config, env or DB | **pass** | `test_ok_settings_cannot_verify`, `test_ok_environment_variables_cannot_verify`, `test_ok_db_tampering_cannot_verify_or_start`, `test_ok_what_it_takes_code_constant_class_attrs_and_policy` |
| Real containment of any backend | **not verified** (no backend independently verified in this environment) | |
| **History** | | |
| PID reuse never merged into the same identity | **pass** | `test_qa_history.test_ok_pid_reuse_*`, `test_ok_pid_only_identity_never_same_identity` |
| Replay never executes; originals preserved; AI replay needs approval | **pass** | `test_ok_rules_replay_executes_nothing_with_hostile_records`, `test_ok_ai_replay_cloud_requires_approval_and_preserves_original` |
| Recorder non-blocking (stuck worker, full queue, locked DB) | **pass** | `test_ok_hooks_never_block_with_stuck_worker_and_full_queue`, `test_ok_hooks_never_block_with_locked_database` |
| Watchlist and FP-journal validation; storage cleanup scope | **pass**, except QA-30 | `test_qa_history.*` |
| **Frontend (phase 2)** — static review plus `bun test` (`ui/src/qa/qa_ui.test.tsx` unless named otherwise); nothing below was exercised in a browser | | |
| Type check, lint, build, existing UI tests | **pass** | U1–U5 |
| Fixtures only in dev/test paths; none in the production bundle | **pass** | U4; `test_ok_fixtures_only_reach_the_dev_build_behind_import_meta_env_DEV` (the only product import of `__fixtures__` is `App.tsx:30`, behind `import.meta.env.DEV && ?fixtures`) |
| Raw HTML sinks (`dangerouslySetInnerHTML`, `innerHTML`, `srcdoc`, iframe, `document.write`, `DOMParser`, `eval`); no markdown or HTML renderer dependency | **pass** | `test_ok_no_raw_html_sinks_in_product_code`, `test_ok_no_markdown_or_html_renderer_dependency` |
| QA-05 / QA-27 sinks: intel source excerpt, titles, summaries, evidence citations render as escaped text; markdown link/image syntax stays inert text | **pass** (UI side; the backend findings stay open) | `test_ok_no_active_non_provider_links_in_rendered_evidence_with_adversarial_data` (every free-text field of the captured evidence set to `<script>`, `<img onerror>`, markdown links/images, a raw `<a>`, and every URL field to `javascript:`); `ResearchTab.tsx:62` renders `s.excerpt` as a React text child (reviewed; the component needs a live query, so it is not rendered in the test) |
| Pass 2 views (sandbox status/backends/report, export preview, pseudocode, comparison, timeline, history, graph, replay, baseline comparison, storage, FP reviews) plus static overview, verdict, chat, intel preview and transfer preview with hostile data | **pass** | `test_ok_hostile_markup_is_inert_text_in_every_pass2_view` (no script, img, iframe, object, event-handler or `src` attribute, no anchor at all) |
| Bidi control characters (U+202E etc.) in untrusted text | **fail** (QA-37) | `test_finding_bidi_controls_rendered_raw_in_untrusted_text` |
| Links: only `providerSourceHref`-approved provider pages are active, with `rel="noreferrer noopener"`; no `window.open`/`location` navigation | **pass** | `test_ok_every_investigation_link_goes_through_providerSourceHref_with_noopener_noreferrer`, `test_ok_provider_link_policy_accepts_only_exact_https_provider_hosts` (14 lookalike/scheme/credential/port/IP cases refused); legacy Inspector links: `test_ok_legacy_external_links_only_reach_fixed_reputation_sites` |
| Token: never in a URL, never in browser storage or logs; SSE and polling send `X-Token` | **pass** | `test_ok_token_never_stored_or_logged_in_the_browser`, `test_ok_job_stream_and_polling_send_the_token_only_as_a_header` (SSE, reconnect, 429 fallback to polling, final GET), `test_ok_client_refuses_any_url_carrying_the_token`; existing `client.test.ts`, `jobs.test.ts` |
| Approval boundary: approvals only from an explicit confirm handler, with the server's `approval_request`/binder input; never on drawer open, effects, model responses or polling | **pass** | `test_ok_user_confirmations_are_created_only_by_the_approval_dialog_confirm_handler` (`userConfirmed()` is called only at `ApprovalDialog.tsx:52`; every `issueApproval` call passes that dialog's confirmation); review of every `useEffect` (none issues a write); existing `approvals.test.ts`, `pass2.test.tsx`. Flows reviewed: cloud AI (`RunFlow.tsx:138-142`), intel (`ResearchTab.tsx:260-278`), rules accept/rollback, baselines, raw export, storage cleanup (`ServerApproval.tsx`), sandbox cleanup/start (`session.tsx:307-345`). See the note on the 403 probe pattern |
| Clickjacking of those confirm handlers (framing of the UI page) | **fail** (QA-38) | `tests/qa/test_qa_ui_serving.py::test_finding_dashboard_page_can_be_framed_and_has_no_csp` |
| UI page: foreign Host refused, not cached; `/assets/` traversal refused | **pass** | `test_ok_page_is_html_uncached_and_refused_for_foreign_hosts`, `test_ok_assets_route_refuses_traversal` |
| Sandbox: Start disabled while execution is unavailable, with a visible reason; no containment claim | **pass** | `test_ok_sandbox_start_stays_disabled_with_the_server_reason_whatever_else_claims_readiness` (backend "verified", session ready, `containment_verified: true`, empty server reason); existing `pass2.test.tsx` sandbox tests |
| Export: Blob download only, `application/octet-stream`, plain file name; exported HTML never rendered | **pass** | `test_ok_hostile_export_is_saved_as_octet_stream_blob_with_a_plain_name` (traversal + RLO name → `[A-Za-z0-9._-]+.html`); existing `pass2.test.tsx` export tests; no iframe/`srcdoc` anywhere (above) |
| QA-24 / D9: the stored model list is a GET with no discovery; discovery is a POST from a click only | **pass** | `test_ok_model_discovery_is_a_click_only_post_and_the_stored_list_is_a_get` (`SettingsView.tsx:302` is the only caller) |
| Invalid or stale responses | **pass** | validator errors become `invalid_response` with the JSON path (existing `client.test.ts`, `contract.test.ts`); `useV1Query` aborts and ignores answers for an old key (`useV1.ts:16-46`); the drawer remounts per investigation (`InvestigationsView.tsx:140` `key={selected}`) |
| Large lists paginated or bounded | **pass** (review) | investigations, audit, imports, strings, capabilities, functions (50/page), sandbox sessions (25/page), events (cursor, 50), timeline, baselines, watch hits, stored models (50/page); evidence cards 50 at a time; graph by node limit; Behavior reads the newest 200 sessions and says so |
| No fabricated scores or progress | **pass** (review) | percentages only from server fractions (`ProgressBar` shows "not measurable" for null; comparison metrics with explicit denominators; detector coverage ratio); AI verdict has no score (existing `render.test.tsx`) |
| Accessibility basics: labels on inputs and icon buttons, keyboard-resizable drawer, dialogs | **pass** (static review); **not tested** interactively | every icon-only button has `aria-label` (copy, reload); every select/input has `aria-label`, `Field` (`htmlFor`) or a wrapping `<label>`; drawer edge is `role="separator"` with `aria-valuenow/min/max`, `tabIndex=0`, ←/→/Home/End (`layout.tsx:49-87`); Radix dialogs. Focus order, focus return and screen-reader output need manual verification |
| Desktop/mobile layout, real interaction timing | **not tested** (requires manual verification) | |
| **Phase 3 (fix-round) additions** — `tests/qa/test_qa_fixround_*.py`, `test_qa_ui_serving.py`, `ui/src/qa/qa_ui.test.tsx` | | |
| Job lock retry and reaper (QA-02 fix): typed 503 `db_busy` on cancel during a lock, outcome persisted after the retry budget, exactly one final event | **pass** | `test_qa_fixround_foundation.JobLockFixTests.test_ok_qa02_reaper_persists_outcome_after_lock_outlasts_retry_budget` |
| Redaction after the QA-03/22/23 fixes: fixed forms and variants (case, quotes, `=`/space) redacted; public IPv6, hashes, `C:\Users\Public`, section names kept | **pass**, with over-matching (QA-40), residual gaps (QA-41) and trailing-period IPs (QA-42) | `test_qa_fixround_foundation.RedactionFixTests.*` |
| Token-in-URL (double/triple/mixed encoding, path, fragment); deep JSON in free-form fields; redirect origin incl. explicit `:443`; whole `fec0::/10`; header CR/LF never echoed | **pass** | `test_qa_fixround_foundation.HttpFixTests.*`, `OutboundFixTests.*` |
| DB backups: one per upgrade, none on a fresh DB, pruned to 3, unrelated files kept | **pass**, except QA-43 | `test_qa_fixround_foundation.BackupFixTests.*` |
| UI page CSP/XFO (QA-38 fix): built page `script-src 'self'` only; legacy fallback `'unsafe-inline'` scripts but same framing/plugin/base rules; assets nosniff; built bundle has no inline script, eval, worker or remote CSS | **pass** | `test_qa_ui_serving.test_ok_built_page_gets_strict_script_policy_and_legacy_page_keeps_framing_protection`, `test_qa_fixround_foundation.ServerFixTests.*`; F6. Real browser rendering under the CSP **not tested** |
| QA-37 fix (JSX runtime wrapper `ui/src/lib/jsx/`): bidi controls shown as `⟨U+…⟩` in every pass 2 view, evidence, static overview, tooltips and dialog titles; production bundle carries it | **pass**, except input `value`s (QA-39) | `qa_ui.test.tsx` → `test_ok_bidi_controls_visible_in_every_pass2_view_with_adversarial_data`; F6 |
| Static: batched string store never exposes a partial set; failure midway leaves no staging rows; tools and Authenticode read pinned registered bytes; readers and read-only mappings coexist with the pin; open writer → typed 409 `artifact_in_use`, artifact stays valid; pin released on error; per-section entropy unchanged, total work ≤ 2× file size | **pass** | `test_qa_fixround_static_rules.StaticFixRoundQa.*`, `EntropyAmplificationFixQa.*` |
| Deep/static changed-artifact markers on every sub-resource (QA-34/35) | **pass** | `test_ok_qa34_…`, `test_ok_qa35_…` |
| Rules: cross-investigation refs, markup variants (entities, fullwidth, case, whitespace) rejected; ordinary text accepted; secrets never served; hooks fail open; off-thread hashing bounded and de-duplicated; 4 high-severity rules not exceptable | **pass**, except QA-51 (placeholders rejected) and QA-52 (hash cache) | `test_qa_fixround_static_rules.RulesFixRoundQa.*` |
| AI: approval bound to operation, provider, model, mode, targets and chat message; key schema rejects controls without echo; D9 GET zero egress, POST gated, audited, bounded | **pass**, except QA-44, QA-45, QA-46 | `test_qa_fixround_ai_intel_history.CloudApprovalBindingTests.*`, `ModelDiscoveryTests.*`, `ApiKeySchemaTests.*`, `PromptNeutralizationTests.*` |
| Intel: query allow-list and secret names; sanitizer bypass set (nested tags, `<svg/onload`, autolinks, reference links, entities); stored rows re-sanitized on read; api_key trailing newline | **pass**, except QA-47, QA-48, QA-49 | `test_qa_fixround_ai_intel_history.FullUrlQueryTests.*`, `SanitizerTests.*`, `IntelSourceReadTests.*`, `IntelApiKeyTests.*` |
| History: `App.close()` joins the recorder, bounded while it is blocked on a locked DB; cleanup target exact; exports and filenames free of bidi controls; watchlist wildcard needs two labels | **pass**, except QA-50 | `test_qa_fixround_ai_intel_history.RecorderCloseTests.*`, `ExportBidiTests.*`, `HistoryValidationTests.*`; F2 |

## 5. Findings

Severity scale:
- **critical:** a boundary break (approval bypass, command execution, unconsented upload, sample execution).
- **high:** a security control missing on a reachable path.
- **medium:** a defence-in-depth gap, or a contract violation with limited impact.
- **low:** hygiene.

Owners follow LEDGER §2: foundation = Agent 1, ai = 2, intel = 3, staticanalysis = 4, rules = 5, deep = 6, sandbox = 7, frontend = 8, history = 9, `server.py`/`sentinel/app.py` = Lead.

**Phase 3 status (re-tested on `5357369`):** 34 verified-fixed, 3 partially fixed, 0 still open; 14 new findings QA-39 to QA-52 are **open**.

**There are no critical or high findings in any phase.** In particular, no approval bypass, no sample execution, no argument injection, no host execution fallback, no way to mark sandbox containment as verified, no raw-HTML sink and no active link to a non-provider URL in the UI was found.

### Phase 3: status of phase 1–2 findings

"verified-fixed" means the original `test_finding_*` now passes (none was edited, §3.4) and the phase 3 regression tests for that fix pass. "partially fixed" means the reported case is fixed but a closely related case in the same scope is not; the residual is filed as a new finding.

| ID | Status | Evidence (phase 3) |
|---|---|---|
| QA-01 | verified-fixed | `WriteLockHoldTests` passes (longest tx 0.27 s); F3: 0.30 s at 20000 strings (was 150.83 s); `test_ok_qa01_partial_strings_never_visible_during_batched_store`, `test_ok_qa01_failure_midway_leaves_no_staging_rows_…` |
| QA-02 | verified-fixed | phase 1 test passes; `test_ok_qa02_reaper_persists_outcome_after_lock_outlasts_retry_budget` (cancel during lock → 503 `db_busy`, `Retry-After`, one final event) |
| QA-03 | partially fixed | the four reported forms and their variants are redacted (`test_ok_qa03_fixed_cli_forms_and_their_variants_redacted`); other common credential forms still sent → QA-41 |
| QA-04 | partially fixed | query allow-list and secret names fixed (`test_ok_qa04_secret_query_params_redacted`, `test_ok_query_allow_list_drops_unknown_and_rejects_secret_names`); `;jsessionid=` path parameters still sent → QA-47 |
| QA-05 | verified-fixed | phase 1 test passes; `test_ok_markup_and_link_bypasses_neutralized`, `test_ok_rows_from_old_sanitizer_resanitized_on_read` (over-deletion: QA-49) |
| QA-06 | verified-fixed | phase 1 test passes; `test_ok_qa06_refs_must_belong_to_the_given_investigation`, `test_ok_qa06_without_investigation_id_…` |
| QA-08 | verified-fixed | both phase 1 tests pass; `test_ok_qa08_engine_state_faults_return_inputs_unchanged` |
| QA-09 | verified-fixed | phase 1 test passes (0 files hashed inline); `test_ok_qa09_large_file_hashed_off_thread_then_matches_on_a_later_iteration`, `…_queue_bounded_deduplicated_single_worker`, `…_budgeted_inline_hash_bounded_per_call` |
| QA-10 | verified-fixed | `CloseRaceTests` OK in F1 and 3 more runs (F2); `test_ok_close_joins_recorder`, `test_ok_close_bounded_while_recorder_blocked_on_locked_db` (9.5 s, no crash) |
| QA-11 | verified-fixed | phase 1 test passes; `BackupFixTests.test_ok_*` (new edge case: QA-43) |
| QA-12 | verified-fixed | phase 1 test passes; `test_ok_qa12_…` (double/triple/mixed encoding, path, fragment) |
| QA-13 | verified-fixed | phase 1 test passes; `test_ok_qa13_…` (deep nesting in free-form fields never 500) |
| QA-14 | verified-fixed | phase 1 test passes; `test_ok_qa14_…` |
| QA-15 | verified-fixed | phase 1 test passes; `test_ok_compare_approval_not_usable_for_other_operation_or_targets`, `test_ok_explain_approval_not_usable_for_compare_or_other_model`, `test_ok_chat_approval_bound_to_exact_message` (reordered targets accepted once: same sorted set) |
| QA-16 | verified-fixed | phase 1 test passes (`policy.py:62-63` ships both gates disabled with a reason) |
| QA-17 | verified-fixed | phase 1 test passes (`approvals.py:109` filters by session) |
| QA-18 | verified-fixed | phase 1 test passes; `test_ok_cleanup_binder_requires_exact_target` |
| QA-19 | verified-fixed | phase 1 test passes; `test_ok_qa19_…` (explicit `:443` same origin; other port drops credentials and body) |
| QA-20 | verified-fixed | phase 1 test passes; `test_ok_qa20_…` (literal, DNS, redirect) |
| QA-21 | verified-fixed | phase 1 test passes; `test_ok_ai_api_key_rejected_without_echo`, `test_ok_legacy_stored_bad_key_never_echoed_or_sent`, `test_ok_qa21_…` ×2, `test_ok_intel_api_key_trailing_newline_and_controls_rejected` |
| QA-22 | verified-fixed | phase 1 test passes; `test_ok_qa22_…` |
| QA-23 | verified-fixed | phase 1 test passes; `test_ok_qa23_…`, `test_ok_redaction_keeps_ordinary_evidence` (trailing-period case: QA-42) |
| QA-24 | verified-fixed | phase 1 test passes; `test_ok_get_models_is_storage_only_zero_egress`, `test_ok_post_discovery_*`, `test_ok_hostile_and_huge_model_lists_bounded`; UI: `test_ok_model_discovery_is_a_click_only_post_and_the_stored_list_is_a_get` |
| QA-25 | verified-fixed | phase 1 test passes; `test_ok_qa25_markup_and_handler_variants_rejected_in_rationale_and_reason`, `test_ok_qa25_ordinary_text_still_accepted` (placeholder regression: QA-51) |
| QA-26 | verified-fixed | phase 1 test passes; `test_ok_qa26_secrets_in_rationale_and_reason_never_served` |
| QA-27 | verified-fixed | phase 1 test passes; `test_ok_markup_and_link_bypasses_neutralized` |
| QA-28 | verified-fixed | phase 1 test passes; `test_ok_all_formats_default_and_raw_strip_bidi` |
| QA-29 | verified-fixed | phase 1 test passes; `test_ok_format_and_bidi_characters_removed_from_prompt` (line separators: QA-46) |
| QA-30 | verified-fixed | phase 1 test passes; `test_ok_watchlist_wildcard_needs_two_labels` (multi-label suffixes: QA-50) |
| QA-31 | verified-fixed | phase 1 test passes (it now counts nothing, because the section path no longer calls `peparse.entropy`); the replacement measure `test_ok_overlapping_sections_scan_each_byte_a_bounded_number_of_times` reads 2.0× the file size with 96 overlapping sections, as with one (was 97×); `test_ok_span_entropies_equal_per_span_reference_…` (400 random span sets) |
| QA-32 | verified-fixed | phase 1 test passes; `test_ok_qa32_tool_reads_registered_bytes_and_file_cannot_be_swapped_while_pinned`, `test_ok_pin_coexists_with_readers_and_read_only_mappings`, `test_ok_open_writer_gives_typed_artifact_in_use_…`, `test_ok_pin_released_when_a_step_inside_it_fails` |
| QA-33 | verified-fixed | phase 1 test passes; `test_ok_qa33_signature_observed_on_pinned_registered_bytes` |
| QA-34 | verified-fixed | phase 1 test passes; `test_ok_qa34_functions_list_detail_and_share_marked_only_when_changed` |
| QA-35 | verified-fixed | phase 1 test passes; `test_ok_qa35_every_static_sub_resource_marked_only_when_changed` |
| QA-37 | partially fixed | phase 2 test passes; `test_ok_bidi_controls_visible_in_every_pass2_view_with_adversarial_data`; prefilled input values still raw → QA-39 |
| QA-38 | verified-fixed | phase 2 test passes; `test_ok_built_page_gets_strict_script_policy_and_legacy_page_keeps_framing_protection`; F13 |

### Phase 4: status of phase 3 findings and QA-53 (`main` `40a946b`)

Scope (lead): the fixes for QA-39 to QA-52 (fix/01-foundation-r2, fix/02-03-ai-intel-r2, fix/05-09-rules-history-r2), QA-53, and the lead's edit to two QA tests. Commands, from the worktree root unless noted:
- **P1:** `git merge --no-edit main` → `40a946b`. `git diff 2f0cbd2 HEAD -- tests/qa ui/src/qa` changes only `d6def7b`, the lead's isolation edit to `test_qa_fixround_foundation.ServerFixTests` (legacy-page CSP test) and `test_qa_ui_serving.test_ok_built_page_…`. Both now serve the legacy fallback from a temp root that has only `index.html`, so a built `ui/dist` in the tree can't change which page is tested. No assertion changed. **Accepted.**
- **P2:** `python -X faulthandler -m unittest discover -s tests -t .` → `Ran 839 tests in 286.918s` / `OK`: every QA test passes, including all 15 phase 3 `test_finding_*` methods and the lead's `tests/foundation/test_redaction_credentials.py::test_adversarial_long_strings_redact_in_linear_time`.
- **P3:** `bun test` (in `ui/`) → `309 pass, 0 fail`. This includes QA-39's `test_finding_bidi_controls_raw_in_prefilled_input_values`.
- **P4 (QA-53, independent):** `Redactor(usernames=("bob",), computer_names=("PC1",)).text()` on 27 adversarial shapes at 64 Ki characters each. Examples: runs of spaces, dashes or quotes; `--password ` and `password` repeated; `a@`; `1.`; `fd00:`; unterminated `-----BEGIN RSA PRIVATE KEY-----` headers; `eyJ…`; `net user `; `aT` camelCase; `/p `; `http://a:`; `C:\Users\`; `ConvertTo-SecureString `; `-u`; `&token`; `/user:`; `10.0.0.`; backslashes; `k=`; `-P `; `/rp `; a dotted string before an `@`.
  - The worst case took 0.116 s (`k=` chain).
  - At 128 Ki characters, 8 shapes took 1.9–2.0× as long as at 64 Ki, so time grows linearly. Before the fix, 32 Ki characters took 23 s (lead's measurement).

| ID | Status | Evidence (phase 4) |
|---|---|---|
| QA-39 | verified-fixed | `qa_ui.test.tsx` finding test passes. The input shows `showControls(path)` and keeps the exact value through `restoreControls`, with a note that the path contains direction controls (`StaticTab.tsx`, `display.ts`). |
| QA-40 | verified-fixed | `test_finding_secret_flag_pattern_swallows_next_switch_and_url_authority` passes (P2) |
| QA-41 | verified-fixed | the curl, camelCase and Windows plaintext-credential finding tests pass (P2) |
| QA-42 | verified-fixed | `test_finding_private_ip_before_sentence_period_not_redacted` passes |
| QA-43 | verified-fixed | `test_finding_prune_deletes_the_backup_it_just_wrote_…` passes (`db.py`) |
| QA-44 | verified-fixed | `test_finding_discovered_model_id_with_trailing_newline_stored` passes |
| QA-45 | verified-fixed | `test_finding_cancelled_model_discovery_still_completes_and_overwrites_list` passes |
| QA-46 | verified-fixed | `test_finding_line_separators_reach_prompt_data_block` passes |
| QA-47 | verified-fixed | `test_finding_path_parameter_session_id_sent_in_full_url_mode` passes. `;name=value` path parameters are always dropped. |
| QA-48 | verified-fixed | `test_finding_benign_query_names_rejected_by_substring_match` passes. Names are now split into tokens (on punctuation, camelCase and digits) before matching. |
| QA-49 | verified-fixed | `test_finding_non_tag_angle_text_deleted` passes. A tag now opens only when `/`, `!`, `?` or a letter directly follows `<`. |
| QA-50 | verified-fixed | `test_finding_watchlist_accepts_multi_label_public_suffix_wildcard` passes |
| QA-51 | verified-fixed | `test_finding_rationale_quoting_sentinel_redaction_placeholders_rejected` passes. Only the exact `PH` tokens are exempt, and they are replaced by a space before the markup scan. |
| QA-52 | verified-fixed | `test_finding_rules_hash_cache_trusts_size_and_mtime_…` passes. The cache key now includes the file id and NTFS change time, with a 300 s maximum age. |
| QA-53 | verified-fixed | lead's linear-time test passes (P2); P4 |

Lows found in phase 4 (listed, no tests, per the lead's scope):
- **QA-39 marker ambiguity.** A path that literally contains marker text such as `⟨U+202E⟩` is turned into the control character by `restoreControls` when the user edits the field. The code comment documents this.
- **QA-52 residual window.** An attacker who can also restore the NTFS change time (`SetFileInformationByHandle`) keeps the stale hash for up to `MAX_AGE` (300 s), as `rules/hashing.py` documents.

### Phase 3: new findings

These were all **open after phase 3**; phase 4 verified every one fixed (table above). Tests are `test_finding_*` methods that failed while the finding was open (F8, F10–F12, and my combined rerun: `python -m unittest tests.qa.test_qa_fixround_foundation tests.qa.test_qa_fixround_ai_intel_history tests.qa.test_qa_fixround_static_rules tests.qa.test_qa_ui_serving` → `Ran 78 tests in 71.670s` / `FAILED (failures=28)`, all 28 inside the 15 Python `test_finding_*` methods).

| ID | Sev | Title | Owner | Test |
|---|---|---|---|---|
| QA-41 | medium | Redaction still sends other common credential forms: `curl -ubob:PASS`/`-U`, camelCase names (`accessToken=`, `"refreshToken":`, `clientSecret=`, `?sessionToken=`), Windows plaintext passwords (`ConvertTo-SecureString "pw" -AsPlainText`, `net user bob pw /add`, `schtasks … /rp pw`, `sqlcmd -P pw`) (QA-03 residual) | 1 | `test_qa_fixround_foundation.RedactionFixTests.test_finding_curl_attached_user_password_not_redacted`, `…test_finding_camelcase_secret_names_not_redacted_in_text_and_query`, `…test_finding_windows_plaintext_credential_forms_not_redacted` |
| QA-47 | medium | Intel full-URL lookups still send `;jsessionid=`/`;sid=` path parameters (QA-04 residual) | 3 | `test_qa_fixround_ai_intel_history.FullUrlQueryTests.test_finding_path_parameter_session_id_sent_in_full_url_mode` |
| QA-52 | medium | Rules hash cache is keyed by path, size and mtime: an in-place same-size swap that restores the mtime keeps the file excepted (pre-existing, not a regression) | 5 | `test_qa_fixround_static_rules.RulesFixRoundQa.test_finding_rules_hash_cache_trusts_size_and_mtime_so_swapped_file_stays_excepted` |
| QA-39 | low | Bidi controls still raw in prefilled input values (Static tab "File to analyze" from the sample path) (QA-37 residual) | 8 | `ui/src/qa/qa_ui.test.tsx` → `test_finding_bidi_controls_raw_in_prefilled_input_values` |
| QA-40 | low | Redaction over-matching destroys ordinary evidence: `-PassThru -WindowStyle Hidden` → `-PassThru <redacted> Hidden`, `/passive /norestart`, `http://keycloak:8080/…` → `http://keycloak:<redacted>`, `--hotkey F12` | 1 | `test_qa_fixround_foundation.RedactionFixTests.test_finding_secret_flag_pattern_swallows_next_switch_and_url_authority` |
| QA-42 | low | A private IP followed by a full stop is not redacted (`192.168.1.10.`, `fd00::1.`) | 1 | `…RedactionFixTests.test_finding_private_ip_before_sentence_period_not_redacted` |
| QA-43 | low | Backup pruning can delete the backup it just wrote when older backups carry later timestamps (clock moved back, copied data folder); the upgrade then runs without a backup | 1 | `test_qa_fixround_foundation.BackupFixTests.test_finding_prune_deletes_the_backup_it_just_wrote_when_older_backups_have_later_stamps` |
| QA-44 | low | Discovered model ids and `default_model` accept a trailing newline (`$` instead of `\Z`/`fullmatch`; same class as `688b08c`) | 2 | `test_qa_fixround_ai_intel_history.ModelDiscoveryTests.test_finding_discovered_model_id_with_trailing_newline_stored` |
| QA-45 | low | Cancelling model discovery is ignored: the job completes and overwrites the stored list | 2 | `…ModelDiscoveryTests.test_finding_cancelled_model_discovery_still_completes_and_overwrites_list` |
| QA-46 | low | U+2028/U+2029 reach the prompt's data block raw (`clean_text` drops only Cc/Cf/Cs/Co/Cn) | 2 | `…PromptNeutralizationTests.test_finding_line_separators_reach_prompt_data_block` |
| QA-48 | low | Intel secret-name check matches substrings, so harmless URLs (`keyword=`, `side=`, `codec=`, `assessment=`, `design=`) are refused as `sensitive_url` | 3 | `…FullUrlQueryTests.test_finding_benign_query_names_rejected_by_substring_match` |
| QA-49 | low | Intel sanitizer deletes text that is not a tag: `if size < max and flag > 0` → `if size 0` | 3 | `…SanitizerTests.test_finding_non_tag_angle_text_deleted` |
| QA-50 | low | Watchlist accepts `*.co.uk`/`*.com.au` (QA-30 residual; watchlists only notify) | 9 | `…HistoryValidationTests.test_finding_watchlist_accepts_multi_label_public_suffix_wildcard` |
| QA-51 | low | QA-25 regression: a model proposal whose rationale quotes Sentinel's own placeholders (`<user>`, `<private-ip>`, `<redacted>`) is rejected 422 `executable_content` | 5 | `test_qa_fixround_static_rules.RulesFixRoundQa.test_finding_rationale_quoting_sentinel_redaction_placeholders_rejected` |

| ID | Files | Expected → actual | Suggested fix |
|---|---|---|---|
| QA-39 | `ui/src/lib/jsx/display.ts:20` (`TEXT_ATTRS` deliberately excludes `value`); sink `ui/src/features/static/StaticTab.tsx:517` (`useState(hints.paths[0])`), `:536` | `C:\Users\Public\invoice‮fdp.exe` in the snapshot path → the "File to analyze" field (the file the user is about to register) shows `…invoiceexe.pdf` | Show a visible marker or warning next to inputs prefilled from evidence (e.g. render `showControls(path)` as a hint and a "direction controls" tag like `CopyValue`); keep the raw value in the field so the path still resolves |
| QA-40 | `sentinel/foundation/redaction.py:25` | Ordinary switches and URL authorities kept → the value after any flag containing `pass`/`key`/`token`… is redacted, even when it is the next switch or a port/path | In the space-separated form, never take a value starting with `-` or `/`; require the secret word to be a whole flag segment; add `(?<![\w:/-])` before `/` |
| QA-41 | `sentinel/foundation/redaction.py:18-41` | The listed values redacted before cloud transfer → sent verbatim (FakeTransport body) | Treat lower→upper case changes as name boundaries (the dict-key path `SECRET_KEY` already catches these); optional separator for `-u`/`-U` values containing `:`; patterns for `ConvertTo-SecureString … -AsPlainText`, `net user <u> <pw>`, `/rp <pw>`, `-P <pw>` |
| QA-42 | `sentinel/foundation/redaction.py:65-66` | `beacon to 192.168.1.10.` → `<private-ip>.`; actual unchanged (IPv4 since baseline; IPv6 via the QA-23 fix) | Allow a trailing `.` not followed by a digit |
| QA-43 | `sentinel/foundation/db.py:284-289` (`old[:-keep]` sorted by the UTC stamp in the name) | New backup always survives → deleted immediately when existing names sort later; function still returns its path | Exclude the new file from pruning, or prune by mtime |
| QA-44 | `sentinel/ai/providers.py:24` (`MODEL_RE`, used at `:348`, `service.py:147`), `ai/schemas.py:6` | `"evil\n"` skipped / 422 → stored `['evil\n','fine']`; `POST /providers` with `default_model: "m\n"` → 201 | `fullmatch` or `\Z` |
| QA-45 | `sentinel/ai/service.py:763-774` | Cancel during discovery → `cancelled`, list unchanged; actual `completed`, list overwritten | `job.check()` before `set_models` |
| QA-46 | `sentinel/ai/prompts.py:64-71` | U+2028/2029 removed (as intel does) → raw in `command_line`/`window_title` | Also drop Zl/Zp, or escape them in the data block |
| QA-47 | `sentinel/intel/indicators.py:127` (path kept verbatim) | `;jsessionid=…` refused as `sensitive_url` or dropped → sent to URLhaus | Apply the secret-name check to `;name=value` path segments, or strip them |
| QA-48 | `sentinel/intel/indicators.py:30-31` | Harmless parameter names dropped (they are dropped anyway) and the lookup proceeds → whole URL refused | Match on token boundaries, or drop unknown parameters without rejecting |
| QA-49 | `sentinel/intel/sanitize.py:17` (`_TAG` allows whitespace after `<`) | `if size < max and flag > 0` kept with fullwidth brackets → `if size 0` | Drop the `\s*` after `<` |
| QA-50 | `sentinel/history/service.py:68-70` | `*.co.uk` → 422; actual 201 | Small list of multi-label public suffixes |
| QA-51 | `sentinel/rules/validation.py:34` (`EXEC_RE` `[<>]`); placeholders from `foundation/redaction.py:10`; UI submits the model proposal verbatim (`ui/src/features/rules/RulesTab.tsx:347`) | Proposal rationale with `<user>`/`<private-ip>`/`<redacted>` → 201; actual 422 | Allow the exact placeholders, or reject only tag-like `<\s*[a-z!/?]` |
| QA-52 | `sentinel/rules/hashing.py:74` (cache key `(path, size, mtime_ns)`), contrary to `rules/engine.py:7-11` ("exceptions bind to content") | After an in-place same-size rewrite that restores the mtime, the rule's flag returns → stays suppressed until the cache is cleared (companion `test_ok_swapped_file_flag_returns_once_the_hash_is_recomputed`) | Short TTL with background re-hash; add the NTFS file id and change time to the key |

The tables and texts below are the phase 1–2 descriptions as first reported (files, lines and actual behaviour refer to the code before the fix round). Current statuses are in the phase 3 table above.

### Summary table

| ID | Sev | Title | Owner | Test (`tests/qa/…`) |
|---|---|---|---|---|
| QA-01 | medium | Static-analysis string insert holds the DB write lock for minutes under GIL contention | 4 (+1) | `test_qa_legacy.WriteLockHoldTests.test_finding_static_store_holds_db_write_lock_under_gil_contention` |
| QA-02 | medium | `database is locked` leaves jobs `running`/`cancel_requested` forever; cancel returns 500 | 1 | `test_qa_legacy.JobLockTests.test_finding_lock_timeout_leaves_job_running_forever` |
| QA-03 | medium | Redaction misses common CLI credential forms in cloud AI payloads | 1 | `test_qa_outbound.CloudRedactionTests.test_finding_redaction_misses_common_cli_credential_forms` |
| QA-04 | medium | Intel full-URL lookup sends unrecognised secret query parameters | 1 + 3 | `test_qa_outbound.IntelOutboundRedactionTests.test_finding_intel_full_url_unrecognized_secret_query_params_sent` |
| QA-05 | medium | Intel source text keeps raw HTML (stored and served) | 3 | `test_qa_content…test_finding_intel_source_excerpt_keeps_raw_html` |
| QA-06 | medium | Rule proposal can cite evidence from another investigation | 5 | `test_qa_rules.ProposalValidationQa.test_finding_evidence_refs_from_other_investigation_accepted` |
| QA-31 | medium | Overlapping PE sections amplify parser work about 97× (analysis evasion by timeout) | 4 | `test_qa_static_deep…test_finding_overlapping_sections_amplify_parser_work` |
| QA-32 | medium | Optional static tools read the live path; swap-and-restore during the run goes undetected | 4 | `test_qa_static_deep…test_finding_static_tools_read_mutable_registered_path` |
| QA-33 | medium | Authenticode check reads the live path; signature of swapped bytes stored against the registered hash | 4 | `test_qa_static_deep…test_finding_signature_observed_on_mutable_registered_path` |
| QA-38 | medium | The UI page that carries the session token has no CSP and no anti-framing header (clickjacking of approval dialogs) | Lead (+8) | `test_qa_ui_serving.DashboardPageTests.test_finding_dashboard_page_can_be_framed_and_has_no_csp` |
| QA-08 | low | Rules hooks call `mark_hook`/`has_active` outside try/except; an engine fault drops a whole live iteration | 5 | `test_qa_legacy.HookIdentityTests.test_finding_rules_hook_errors_break_live_publication`, `test_qa_rules.HookIdentityQa.test_finding_engine_state_errors_escape_hooks` |
| QA-09 | low | A path-less exception makes `live_loop` hash every matching executable synchronously | 5 | `test_qa_legacy.MonitoringCostTests.test_finding_rules_hook_hashes_files_synchronously_on_live_loop` |
| QA-10 | low | `App.close()` closes the history recorder's in-use connection: native crash | 9 + 1 | `test_qa_legacy.CloseRaceTests.test_finding_app_close_while_history_recorder_writes_crashes_process` |
| QA-11 | low | One full DB backup per package on every upgrade, including a fresh install; never pruned | 1 / Lead | `test_qa_legacy.MigrationRestartTests.test_finding_one_full_backup_per_package_on_every_upgrade` |
| QA-12 | low | Percent-encoded token in the URL not detected | 1 | `test_qa_http.AuthTests.test_finding_percent_encoded_token_in_url_not_detected` |
| QA-13 | low | Deeply nested JSON body gives 500 `internal` (RecursionError) | 1 | `test_qa_http.BodyTests.test_finding_deeply_nested_json_is_500` |
| QA-14 | low | server.py 503 `v1_unavailable` has no `X-Request-Id` and `request_id: null` | Lead | `test_qa_legacy.HookIdentityTests.test_finding_v1_unavailable_503_lacks_request_id` |
| QA-15 | low | `ai.cloud_transfer` approval doesn't bind the operation (explain approval accepted by compare-models) | 2 | `test_qa_approvals.AiCloudTests.test_finding_ai_cloud_approval_operation_not_bound` |
| QA-16 | low | `deep.code_transfer`/`deep.reference_fetch` ship enabled in `DEFAULT_ACTIONS` | 1 | `test_qa_approvals.InventoryTests.test_finding_deep_gates_enabled_when_deep_package_absent` |
| QA-17 | low | `GET /approvals/:id` returns approvals from earlier sessions | 1 | `test_qa_approvals.ListingTests.test_finding_approval_get_by_id_crosses_sessions` |
| QA-18 | low | `history.storage_cleanup` binder ignores its target | 9 | `test_qa_approvals.HistoryTests.test_finding_storage_cleanup_binder_ignores_target` |
| QA-19 | low | Redirect to the same host on another port keeps credentials and body | 1 | `test_qa_outbound.SSRFTests.test_finding_ssrf_same_host_other_port_redirect_keeps_credentials_and_body` |
| QA-20 | low | Site-local IPv6 `fec0::/10` treated as public | 1 | `test_qa_outbound.SSRFTests.test_finding_ssrf_ipv6_site_local_fec0_allowed` |
| QA-21 | low | AI `api_key` accepts CR/LF; the key is then echoed into `job.error` | 2 + 1 | `test_qa_outbound.ApiKeyHygieneTests.test_finding_ai_api_key_control_chars_accepted_and_echoed_into_job_error` |
| QA-22 | low | Well-known token formats (Slack `xox?-`, Google `AIza`, Stripe `sk_live_`) not redacted | 1 | `test_qa_outbound.CloudRedactionTests.test_finding_redaction_misses_well_known_token_formats` |
| QA-23 | low | Usernames outside profile paths and private IPv6 not redacted | 1 | `test_qa_outbound.CloudRedactionTests.test_finding_redaction_username_outside_profile_path_and_private_ipv6` |
| QA-24 | low | `GET /providers/:id/models` causes cloud egress with the stored key | 2 / Lead | `test_qa_outbound.IdleEgressTests.test_finding_get_route_triggers_cloud_egress_with_api_key` |
| QA-25 | low | Markup and event handlers accepted in proposal rationale | 5 | `test_qa_rules.ProposalValidationQa.test_finding_html_event_handler_markup_in_rationale_accepted` |
| QA-26 | low | Secrets in a reject reason stored and served unredacted | 5 | `test_qa_rules.AuditQa.test_finding_secret_in_reject_reason_stored_unredacted` |
| QA-27 | low | Intel excerpts keep markdown link and image syntax | 3 | `test_qa_content…test_finding_intel_excerpt_keeps_markdown_link_syntax` |
| QA-28 | low | Exports keep bidi override characters (U+202E) | 9 (+1) | `test_qa_content…test_finding_export_keeps_bidi_override_characters` |
| QA-29 | low | Bidi overrides from the sample forwarded into the AI prompt | 2 | `test_qa_content…test_finding_bidi_controls_forwarded_into_prompt` |
| QA-30 | low | Watchlist host wildcard accepts `*.com` | 9 | `test_qa_history…test_finding_watchlist_host_accepts_tld_wide_wildcard` |
| QA-34 | low | Deep function data for a changed artifact served with no marker | 6 | `test_qa_static_deep…test_finding_deep_functions_of_changed_artifact_served_unmarked` |
| QA-35 | low | Static strings, imports and capabilities for a changed artifact served with no marker | 4 | `test_qa_static_deep…test_finding_static_sub_resources_of_changed_artifact_served_unmarked` |
| QA-37 | low | Bidi control characters in untrusted text are rendered raw in the UI (file-name/extension spoofing) | 8 | `ui/src/qa/qa_ui.test.tsx` → `test_finding_bidi_controls_rendered_raw_in_untrusted_text` |

IDs are stable. QA-07 was merged into QA-22 during triage and is unused.

### Medium findings

**QA-01: The static-analysis string insert holds the SQLite write lock for minutes under GIL contention**
- **Owner:** Agent 4. Agent 1 is co-owner for busy handling.
- **Files:** `sentinel/staticanalysis/service.py:248-266` (`_store`: `executemany` over every string, inside `with ctx.db.transaction()`, which is `BEGIN IMMEDIATE`); `sentinel/foundation/db.py:9` (`BUSY_TIMEOUT_MS = 10000`).
- **Cause:** `sqlite3` releases the GIL around every row step. While any other Python thread is CPU-bound, each row waits for a GIL switch interval (about 5 ms), and the write lock is held the whole time.
- **Repro:**
  - `test_finding_static_store_holds_db_write_lock_under_gil_contention`: 1000 strings plus one CPU-bound job holds the lock 7.36 s.
  - `tests/qa/perf_static_store_contention.py`: 20000 strings (the default `static.strings_max`) holds it 150.83 s with one CPU-bound job, against 0.06 s with none.
- **Expected:** the write lock is held far below busy_timeout whatever else is running.
- **Actual:** every other writer fails with `sqlite3.OperationalError: database is locked`. Observed: job state transitions in `JobManager._transition`/`_finish`, the history recorder (dropped snapshots), and `POST /jobs/:id/cancel` (500).
- **Not affected:** legacy monitoring (`/api/live` does not use the DB).
- **Fix:** insert strings in bounded batches, each in its own short transaction (staging rows visible only after a final flip). Alternatively build rows into a temp table outside the lock, or store strings as one compressed blob. Either way, keep CPU work out of `transaction()`.
- **[INFERENCE] Likelihood:** this depends on a concurrent CPU-bound in-process job (for example another analysis or a replay). The trigger in the test is a synthetic busy loop.

**QA-02: A DB lock error leaves a job `running` forever, and cancel returns 500**
- **Owner:** Agent 1.
- **Files:** `sentinel/foundation/jobs.py:320` (`_transition` before the try), `:353-358` (the timeout timer is cancelled, then `_finish` runs outside any handler), `:294-295` (`_worker` only logs); `sentinel/foundation/routes.py:127-128` (cancel).
- **Repro:** `test_finding_lock_timeout_leaves_job_running_forever` lowers busy_timeout to 200 ms, has an external connection hold `BEGIN IMMEDIATE` for 1 s, and lets the job finish.
- **Expected:** the job ends in a terminal state (retry, or `failed`), and cancel during the lock returns a typed error.
- **Actual:**
  - The job stays `running` after the lock is released.
  - A later cancel moves it to `cancel_requested` forever, because no worker owns it.
  - Cancel during the lock returns 500 `internal`.
  - Only a restart (`reconcile` → `interrupted`) recovers it.
- **Fix:** retry `_finish`/`_transition` on `OperationalError` with backoff. Keep the timeout timer or a reaper until the final state is persisted. Map `OperationalError` "locked/busy" to a typed 503 or 409 in the HTTP layer.

**QA-03: Redaction misses common CLI credential forms**
- **Owner:** Agent 1.
- **File:** `sentinel/foundation/redaction.py:14-23`.
- **Repro:** `test_finding_redaction_misses_common_cli_credential_forms`.
- **Expected:** these are redacted before an approved cloud AI request: `curl -u bob:PASS`, `--passphrase=PASS`, `aws_secret_access_key=VALUE`, `sshpass -p PASS`.
- **Actual:** all four secret values were in the chat-completions body sent (via FakeTransport) to the cloud host.
- **Mitigation:** the user sees the exact transfer preview before approving.
- **Fix:** add the patterns, and consider redacting all command-line argument values after a flag whose name matches `pass|secret|token|key|auth`.

**QA-04: An intel full-URL lookup sends unrecognised secret query parameters**
- **Owners:** Agents 1 and 3.
- **Files:** `sentinel/intel/indicators.py:140-141`, `sentinel/foundation/redaction.py:22`.
- **Repro:** `test_finding_intel_full_url_unrecognized_secret_query_params_sent`.
- **Expected:** rejected as `sensitive_url`, as `token=`, `apikey=`, `password=`, `sig=` and `code=` already are.
- **Actual:** URLs containing `auth=`, `refresh_token=`, `session_token=` and `X-Amz-Signature=` got an approval issued (201) and were POSTed to the URLhaus endpoint.
- **Fix:** widen the parameter list, or allow-list harmless parameters in full-URL mode (send host and path only by default).

**QA-05: Intel source text keeps raw HTML**
- **Owner:** Agent 3.
- **File:** `sentinel/intel/sanitize.py:13-21` (`clean()`), used by `providers.py:30-31`, `:133-149`.
- **Repro:** `test_finding_intel_source_excerpt_keeps_raw_html`.
- **Expected:** plain text, as `docs/api/intel.md` promises; the contract says never render raw HTML.
- **Actual:** `<script>alert(1)</script> <img src=x onerror=alert(2)>` is returned verbatim in the source excerpt, `summary.meaningful_name`, `type_description`, `threat_label` and the intel evidence.
- **Impact:** XSS only if a UI sink renders HTML. The sub-auditor's grep found none in `ui/src`; phase 2 will confirm.
- **Fix:** strip or escape `<`/`>` in `clean()`.

**QA-06: A rule proposal can cite evidence from another investigation**
- **Owner:** Agent 5.
- **File:** `sentinel/rules/service.py:351-375`.
- **Repro:** `test_finding_evidence_refs_from_other_investigation_accepted`.
- **Expected:** 422 when `evidence_refs` belong to a different investigation than `investigation_id`.
- **Actual:** 201. The later `rules.decision` evidence would cite another case.
- **Fix:** when an `investigation_id` is given, reject refs whose `investigation_id` differs.

**QA-31: Overlapping PE sections amplify parser work about 97×**
- **Owner:** Agent 4.
- **File:** `sentinel/staticanalysis/peparse.py:297-318` (`_sections` computes entropy over each section's raw range, up to 96 sections).
- **Repro:** `test_finding_overlapping_sections_amplify_parser_work`.
- **Expected:** total entropy bytes scanned stays at most 4× the file size.
- **Actual:** 97× with 96 headers each covering the whole file. Sub-auditor timing: a 16 MiB file took 29.3 s, against 0.9 s with one section.
- **[INFERENCE]** At the default 64 MiB `static.max_file_bytes` this approaches the 120 s worker timeout, so a crafted sample can force `worker_timeout`. That is analysis evasion; the timeout kill itself works.
- **Fix:** compute entropy over merged, distinct ranges, or cap the total.

**QA-32 and QA-33: Optional tools and the Authenticode check read the mutable registered path**
- **Owner:** Agent 4.
- **Files:** `sentinel/staticanalysis/service.py:148` (`tools.run(snap, art["path"], …)`), `:154` (`signature.observe(art["path"])`). The only guards are the `revalidate` calls after the read, at `:151` and `:156`.
- **Repro:** `test_finding_static_tools_read_mutable_registered_path`, `test_finding_signature_observed_on_mutable_registered_path`. Each does an in-place, same-size swap during the run, then restores the bytes, file id and mtime.
- **Expected:** "Bind identity to verified bytes; recheck on use". The tool or signature check sees the registered bytes, or the job is blocked.
- **Actual:**
  - Tools (QA-32): the tool saw a different SHA-256, and the job `completed` with capa `ok`.
  - Authenticode (QA-33): a `valid` signature observed on the swapped bytes was stored against the registered hash.
  - Needs a concurrent writer, for example the sample itself running on the host.
- **Fix:** run the tools on a verified private copy, as the Ghidra adapter already does (`test_ok_ghidra_reads_verified_copy_under_swap_and_restore` passes). Or hold a handle that denies write and delete sharing for the whole step. Document the window in `docs/api/static.md` §5.

**QA-38: The UI page has no Content-Security-Policy and can be framed**
- **Owner:** Lead (`server.py`). Agent 8 checks the production build against the policy.
- **Files:** `server.py:731-740` (`GET /` sends `ui/dist/index.html` with the token substituted for `__TOKEN__`) through `server.py:717-726` (`_send`: only `Content-Type` and `Cache-Control`). Pre-existing in the baseline `884bc95` (no CSP or `X-Frame-Options` there either), but the page now renders far more attacker-influenced text and hosts the approval dialogs.
- **Repro:** `test_finding_dashboard_page_can_be_framed_and_has_no_csp` (real `server.py` via `LegacyServer`).
- **Expected:** the page refuses framing (`frame-ancestors 'none'`, plus `X-Frame-Options: DENY` for older engines) and carries a CSP that forbids inline or remote script and plugins.
- **Actual:** neither header. Response headers: `Content-Type`, `Cache-Control: no-store`, `Content-Length`, `Server`, `Date`.
- **Impact:**
  - The approval boundary relies on genuine clicks (`ApprovalDialog` → `userConfirmed()`). A web page the user visits can load `http://127.0.0.1:8765/` in an invisible frame (the Host check passes, because the frame's Host is `127.0.0.1`) and overlay decoys over "Estimate", "Review and send…", the acknowledgement checkbox and "Approve and send". This needs several aligned clicks, so it is a defence-in-depth gap, not a bypass.
  - No second line of defence if a future change introduces an HTML sink for untrusted text (none exists today; see §4).
  - **[INFERENCE, not tested]** Chromium's Private Network Access may restrict public-to-loopback frames in some versions; that is browser-dependent and not a control Sentinel owns.
- **Fix:** on the HTML responses of `/` send `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` and `X-Frame-Options: DENY`. `'unsafe-inline'` for styles is needed for Radix Select's injected `<style>`. The built `index.html` has no inline script (checked in U3's output); the legacy single-file fallback `index.html` has an inline `<script>`, so it needs its own policy (hash or `'unsafe-inline'`), still with `frame-ancestors 'none'`.

### Low findings

| ID | Files | Expected → actual | Suggested fix |
|---|---|---|---|
| QA-08 | `sentinel/rules/hooks.py:94-95`, `:127-128`; wired at `server.py:281`, `:651`, `:671` | An engine fault leaves legacy grading published → `RuntimeError` escapes; `live_loop` skips `LIVE.update` for that iteration and sets `LIVE.error`; `module_detail` raises | Move `mark_hook`/`has_active` inside the existing try/except |
| QA-09 | `sentinel/rules/engine.py:61-80`, `hashing.py:28-72`, `hooks.py:99` | Monitoring hook well under the 3 s interval → with one accepted path-less exception, the first pass SHA-256s every executable with that rule's flag on the `live_loop` thread (0.44–0.50 s for 24×24 MiB; up to 512 MiB per file) | Hash off-thread (queue, match on a later iteration), or require `path` when the rule fires on many processes |
| QA-10 | `sentinel/app.py:82-91`, `sentinel/foundation/db.py:68-77`, `sentinel/history/recorder.py:191-204` | `App.close()` stops the recorder first → child process crashes (`0xC0000374` heap corruption / `0xC0000005` access violation; `ProgrammingError` in the recorder). server.py never calls `close()` today | Give `sentinel.history` a service `close()` that stops and joins the recorder; make `close_all` skip or wait for connections in use |
| QA-11 | `sentinel/app.py:138-146`, `sentinel/foundation/db.py:163-167` | At most one pre-upgrade backup per startup, none on a fresh DB → one full copy per package (6 on a fresh install, 7 on an upgrade), never pruned, written synchronously in `start_v1()` before the legacy server binds | Back up once in `build_app` before the first pending migration (only if the DB had prior versions); prune old backups |
| QA-12 | `sentinel/foundation/http.py:268-270` | A percent-encoded session token in the query → 401 `token_in_url`; actually accepted (200) | Also check `unquote(raw)` (and `+`→space form) |
| QA-13 | `sentinel/foundation/http.py:296-298` | 20k-deep JSON → 400 `invalid_json`; actually 500 `internal` (RecursionError) | Catch `RecursionError` with `ValueError` |
| QA-14 | `server.py:691-699` | 503 `v1_unavailable` carries `X-Request-Id` equal to `request_id` → header missing, `request_id: null` | Generate a `req_…` id and send the header |
| QA-15 | `sentinel/ai/service.py:263-312`, `routes.py:134-137` | An explain approval used on compare-models → `approval_invalid`; actually 202 and consumed (same payload, destination and budget) | Put `operation` and the target list into `target_digest` |
| QA-16 | `sentinel/foundation/policy.py:62-63` | Deep transfer gates disabled at foundation level → enabled unless the deep package's `init` disables them | Ship `enabled=False` with a reason |
| QA-17 | `sentinel/foundation/approvals.py:107-123` | Old-session approval by id → 404; actually 200 with the preview, relabelled "expired" | Filter `get` by `session_digest` |
| QA-18 | `sentinel/history/service.py:283` | Target must be `{"scope":"history"}` → any target accepted (201) | Validate the target |
| QA-19 | `sentinel/foundation/outbound.py:228` | Same host, different port = different origin → `Authorization`/`X-Api-Key`/body kept on the 307 hop to `:8443` | Compare `(scheme, host, port)` |
| QA-20 | `sentinel/foundation/outbound.py:119-142` | `fec0::/10` blocked → sent (literal and via DNS) | Also reject `is_site_local` |
| QA-21 | `sentinel/ai/schemas.py:30`, `foundation/outbound.py:213`, `foundation/jobs.py:348` | Key with CR/LF → 422; actually 201, then `GET /jobs/:id` error message contains `Bearer qa!LEAKED-key…` | Printable-ASCII schema for keys (as intel has); map `ValueError` to `upstream_error`; never include header values in errors |
| QA-22 | `sentinel/foundation/redaction.py:24-30` | `xoxb-…`, `AIza…`, `sk_live_…` redacted → present in the cloud body | Add the patterns |
| QA-23 | `sentinel/foundation/redaction.py:33-34`, `47-53` | `/user:carol` and `fd00::/8` redacted → present in the cloud body | Redact `user:`/`/u` argument values and ULA IPv6 |
| QA-24 | `sentinel/ai/routes.py:53`, `service.py:745` | A GET causes no egress → `GET /providers/:id/models` calls the cloud `/v1/models` with the key (gated by `network.outbound_enabled`, no approval). LEDGER §8 defines it as a GET; it conflicts with contract boundary 3 | Lead decision: make it a POST and decide whether it needs an approval |
| QA-25 | `sentinel/rules/validation.py:33-36` | `<img … onmouseover=>`, `<svg><animate onbegin=>`, `<a href=…>` rejected as `executable_content` → stored (201) | Reject `<`/`>` or any `on\w+=`/`href=` |
| QA-26 | `sentinel/rules/service.py:672-683` | Reject reason redacted like the audit → `password=…` stored and served verbatim by `GET /rule-proposals/:id` and `/rules/events` | Run `redactor.text` before storing |
| QA-27 | `sentinel/intel/sanitize.py` | Markdown link and image syntax neutralized → survives (schemes defanged) | Escape `[ ] ( ) !` |
| QA-28 | `sentinel/history/export.py:108-111`, `148-152`, `211-213`; `foundation/investigations.py:93` | U+202A–202E and U+2066–2069 stripped from exports → present in md, html and json | Strip `Cf` bidi controls, as `safe_display_name` does |
| QA-29 | `sentinel/ai/context.py:86-95`, `175-190` | Bidi controls stripped from prompt evidence → raw U+202E in the request body (data stays delimited) | Apply `clean_text` to evidence strings |
| QA-30 | `sentinel/history/service.py:25`, `57-58` | `*.com` rejected → 201 (watchlists only notify; no trust effect) | Require at least two labels after `*.` |
| QA-34 | `sentinel/deep/decompile.py:361`, `:384`; `deep/__init__.py:125` | Functions of a changed artifact are flagged (`artifact_status`, limitation) or 409 → 200 `completed`, unmarked | Add `artifact_status` and the limitation, as `GET /decompilations/:id` does |
| QA-35 | `sentinel/staticanalysis/service.py:387`, `:407`, `:418` | Same, for strings, imports and capabilities → unmarked | Same |
| QA-37 | `ui/src/features/shared/kit.tsx:100-107` (`CopyValue`), `:154-168` (`JsonText`; `JSON.stringify` keeps U+202E), `:185-200` (`UntrustedText`); every other plain-text render of names, paths, command lines, strings, intel text (e.g. `EvidenceTab.tsx`, `TimelineTab.tsx`) | U+202A–202E, U+2066–2069, U+200E/200F, U+061C from samples are made visible (or stripped) before display → rendered raw, so `invoice‮fdp.exe` displays as `invoiceexe.pdf` in evidence, timeline, strings and JSON views. Same class as QA-28/QA-29 (backend) | One shared display helper that replaces those code points with a visible marker (e.g. `⟨U+202E⟩`), used by `CopyValue`, `UntrustedText`, `JsonText` and the plain-text cells; copy buttons may keep the raw value |

### Notes, not filed as findings

- **Static tool identity is checked by file name only** (`staticanalysis/tools.py:79`). A renamed `python.exe` passes `validate_exe` as `capa.exe`. The user has to configure that path deliberately, and the hash is pinned afterwards. Design note for Agent 4.
- **[INFERENCE, not tested]** `analyzeHeadless.bat` runs through `cmd.exe` without `/D`, so a per-user `HKCU\…\Command Processor\AutoRun` would run first. Agent 6.
- **[INFERENCE, not tested]** `Get-AuthenticodeSignature` may fetch CRLs or certificates through Windows, outside `ctx.outbound` and ignoring `network.outbound_enabled`. It only runs in a user-started static job, and the static docs mention revocation data. Agent 4 and Lead.
- **`sandbox.start` is disabled but not `locked`** in policy, because locked actions can't have binders. The real gate is the code constant `CONTAINMENT_VERIFIED=False`, plus the class attributes, plus the policy. Nothing found can flip it (sandbox coverage above). Lead design note.
- **High-severity legacy rules accept exceptions.** `proc.signature_tampered`, `proc.system_name_path`, `proc.explorer_path` and `vt.detected` can all be excepted; each exception is scoped to one SHA-256 and needs approval. Policy question for the Lead and Agent 5.
- **The approval-issue guard is duck-typed** (any object with `route_name == "approvals.create"`). In-process code could also write the DB directly, so this was not filed.
- **Pre-existing, unchanged behaviour (not introduced by the upgrade):** the legacy `_ok_origin` checks the Host name but not the port, and legacy `GET /api/hash?path=` hashes any readable path for a token holder.
- **Phase 2: the UI asks for history approvals by probing the privileged endpoint.** `requestBaselineApproval`, `requestRawExportApproval` and `requestCleanupApproval` (`ui/src/lib/v1/approvals.ts:202-236`) POST the privileged route without `approval_id` and expect 403 `approval_required`. This is safe only because the server always refuses there; verified in the code (`history/baselines.py:184-188`, `history/export.py:121-124`, `history/service.py:292-297`) and in phase 1's approval tests. If a server change ever let such a call through, the action would run before the user confirms (the UI would then show "The server did not ask for an approval"). A read-only "prepare approval" route would remove the dependency. Agent 8 and the Lead; Agent 8 already noted the audit-log noise.
- **Phase 2: a failed action after a successful approval leaves that approval active until it expires.** For example, `issueApproval` succeeds and the export or cleanup call then fails; a retry issues a new one. Approvals are single-use and short-lived, so this is hygiene only.
- **Phase 2: model discovery and the provider Test button contact the provider with its stored key without a confirmation dialog.** This matches decision D9 (user action, outbound toggle and key required, no evidence sent, audited).
- **Phase 2: legacy Inspector links** (`ui/src/components/Inspector.tsx:53`, `:109`, `:347-348`) open VirusTotal and AbuseIPDB pages for a hash or remote IP with `rel="noreferrer"` (which implies `noopener`). They predate the upgrade and do not go through `providerSourceHref`; the hosts are fixed and values are encoded or hex hashes.
- **Phase 2: the raw-export confirm handler re-reads the format radio** (`replay.tsx:250-251`) instead of the approved `req.params.format`. The modal dialog blocks a change, and the server rejects a mismatch, so this is not filed.
- **Phase 3: rules rationale now rejects every `<` and `>`** (QA-25 fix), so ordinary text such as `size > 1 MB`, `a < b` or `->` gets 422. `docs/api/rules.md` documents this; a usability trade-off, not filed (the placeholder case is QA-51 because Sentinel itself produces it).
- **Phase 3: the QA-31 phase 1 test now passes partly because the section path no longer calls `peparse.entropy`.** Its assertion counts nothing, so the fix is evidenced by the replacement measure in `test_qa_fixround_static_rules` (2.0× file size), not by that test alone.
- **Phase 3: QA-01's job is still slow under GIL contention** (165 s wall for 20000 strings with one CPU-bound job, F3), but it holds the write lock at most 0.30 s, so other writers are no longer blocked.
- **Phase 3: [INFERENCE, not tested]** `http.py` answers any lock error with 503 `db_busy` saying nothing changed. A handler that consumed an approval and then failed on a later write would leave the user with a consumed approval; the retry then gets `approval_invalid`. Agent 1.
- **Phase 3: the QA-37 runtime wrapper maps text only on DOM elements.** Strings returned directly by components, fragment children, Radix-rendered text (tab triggers) and input `value`s bypass it; tooltips and dialog titles/descriptions are wrapped explicitly. A grep of product code found untrusted text only in the input case (QA-39); `<option>` children without `value` (`References.tsx:208,217`, `BaselinesView.tsx:390`, `GraphTab.tsx:93,102`) carry server enums, not sample text. Agent 8 should keep this in mind for new screens.
- **Phase 3: the rules background hash worker and its queue** are a daemon that exits when idle and is not joined on close; hygiene only. Error responses (403/404 JSON) from `server.py` carry no `nosniff`; hygiene only. Artifact records keep the raw `path` (may contain U+202E) by design; `display_name` is cleaned.

## 6. Release gate (final, after phase 4 on `40a946b`)

**Rule:** an open critical or high finding blocks the affected feature. No phase found one, so no feature is blocked on that basis. The gate also applies the contract's execution rule. **After phase 4 (`40a946b`) no finding is open.** The conditions below are updated for phase 4.

| Feature | Gate | Conditions |
|---|---|---|
| Legacy monitoring, scans, rules, exclusions | **Ship** | Unchanged behaviour (byte-identical with v1 attached; F1). QA-08 fixed. Four high-severity identity rules are now non-exceptable (verified). |
| v1 foundation (HTTP, auth, approvals, jobs, artifacts, audit) | **Ship** | All foundation findings, including QA-43 and QA-53 (linear-time redaction), verified fixed. |
| AI explain: local provider | **Ship enabled** | |
| AI explain/chat/compare: cloud provider | **Ship disabled by default** (`network.outbound_enabled=false`, per-transfer approval with exact preview) | Redaction findings QA-03/22/23/40/41/42/53 and AI findings QA-15/21/29/46 fixed. Redaction stays pattern-based, so the user must still review the exact preview before approving. |
| AI model discovery (D9) | **Ship** | GET is storage-only (zero egress, verified); POST gated by outbound and key, audited, bounded. QA-44, QA-45 fixed. |
| Intel lookups | **Ship disabled by default** (outbound off, per-lookup approval with exact preview) | QA-04/05/27/47/48/49 fixed; full-URL mode drops path parameters and unknown query names. |
| Static analysis (basic, advanced with optional tools) | **Ship** | QA-01, QA-31, QA-32, QA-33, QA-35 verified fixed; `artifact_in_use` behaves correctly (readers coexist; writers get a typed 409). |
| Rule proposals and exceptions | **Ship** | QA-06/09/25/26/51/52 fixed. Hash-bound exceptions now re-check file id and change time, and re-hash at least every 300 s. |
| Deep analysis (local Ghidra decompile, references, compare) | **Ship enabled where Ghidra is configured** | Not verified with a real Ghidra. QA-34 fixed. `deep.code_transfer` and `deep.reference_fetch` ship disabled at foundation level (QA-16 fixed). |
| Sandbox: status, backends, preflight, reports | **Ship (read-only)** | |
| Sandbox: execution (`sandbox.start`) | **MUST stay disabled** | Containment was not independently verified for any backend in this environment, and must never be certified from config or a UI label. Verified again in F1 (`test_qa_sandbox` OK) and in the UI (Start disabled with the reason). |
| History, timeline, baselines, exports, replay | **Ship** | QA-10, QA-18, QA-28, QA-30, QA-50 verified fixed. |
| Frontend (`ui/`) | **Ship** | `bun test` 309/309. QA-37, QA-38 and QA-39 fixed (CSP and anti-framing; bidi controls visible, including in prefilled inputs). Interactive behaviour, real rendering under the CSP, focus management and mobile layout are **not tested** and need a manual pass by the user. |

## 7. Phase 2 (UI audit): done

- Commands and results: §3.3. Coverage: the Frontend rows of §4. New findings: QA-37 (low, Agent 8) and QA-38 (medium, Lead), both re-verified in phase 3.
- New tests:
  - `ui/src/qa/qa_ui.test.tsx` (bun test; 17 tests in phase 2, 19 after phase 3). It uses the captured responses (`contract2.ts`) and fixtures with the hostile payload prepended to every free-text field and every URL field set to `javascript:`, re-validated through the client validators, so the render tests follow future response shapes. The source guards read `ui/src` product files (tests, fixtures and test helpers excluded).
  - `tests/qa/test_qa_ui_serving.py` (unittest; 3 tests in phase 2, 4 after phase 3).
- Interactive behaviour is **not tested (requires manual verification)**, because browser automation is not allowed here: clicking through approval dialogs, keyboard resizing of the drawer, focus trapping and return, screen-reader names, mobile layout, the real download of an export, and the dev fixture mode.

## 8. Verification history

| Phase | Base | What was run | Outcome |
|---|---|---|---|
| 1 — backend and `server.py` | `main` `5dd3015` | C1–C12 (§3): 488 existing tests, 219 new QA tests, perf script | 34 findings QA-01 to QA-35 (QA-07 unused; 9 medium, 25 low); no critical or high |
| 2 — UI audit | `main` `78655d9` (frontend pass 2) | U1–U9 (§3.3): tsc, oxlint, vite build + bundle search, `bun test`, static review, `ui/src/qa`, `test_qa_ui_serving` | QA-37 (low), QA-38 (medium); no critical or high. Worker-timeout test retargeted on the lead's request |
| 3 — fix-round re-verification | `main` `5357369` (all fix branches, rebuilt UI) | F1–F14 (§3.4): full Python suite (746 OK) with untouched QA tests, QA-10 race ×3, QA-01 perf script, UI checks, diff review of every fix with three sub-auditors, 77 new phase 3 tests (`tests/qa/test_qa_fixround_*.py`: 74 = 59 `test_ok_*` + 15 `test_finding_*`; `ui/src/qa`: 1 ok + 1 finding; `test_qa_ui_serving`: 1 ok), final combined run 821 Python tests + 308 UI tests | 34 verified-fixed, 3 partially fixed (QA-03, QA-04, QA-37), 0 still open; 14 new findings QA-39 to QA-52 (3 medium, 11 low); no critical or high |
| 4 — narrow final re-verification | `main` `40a946b` (r2 fix branches, QA-53) | P1–P4 (§5 "Phase 4"): diff review of the r2 fixes, the lead's `d6def7b` test-isolation edit (accepted), full Python suite (839 OK), `bun test` (309 pass), 27 adversarial redaction shapes at 64 Ki plus scaling at 128 Ki | QA-39 to QA-53 verified-fixed; no finding open; no new medium or higher; 2 lows listed without tests |
