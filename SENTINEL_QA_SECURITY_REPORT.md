# Sentinel upgrade: independent QA and security report (Agent 10)

Status: **Phase 1 (backend and server.py integration) is complete. Phase 2 (UI audit) is pending**: it waits for the lead to merge frontend pass 2 and authorize `git merge main`.

Every result below comes from a command run in this worktree. Anything inferred without a run is marked **[INFERENCE]**. Nothing here certifies sandbox isolation.

## 1. Scope

- **In scope (phase 1):**
  - `server.py` integration: the rules (D8) and history hooks, `start_v1`, `v1_dispatch`.
  - The `/api/v1` foundation: HTTP, approvals, jobs, DB, outbound, credentials, redaction.
  - Every feature package: `ai`, `intel`, `staticanalysis`, `rules`, `deep`, `sandbox`, `history`.
  - Legacy compatibility, migrations, restart, concurrency, and monitoring latency.
- **Out of scope until phase 2:** `ui/**` (tsc, oxlint, vite build, bun test, static UI review).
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

## 4. Coverage matrix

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
| **Frontend (phase 2)** | **pending** | |

## 5. Findings

Severity scale:
- **critical:** a boundary break (approval bypass, command execution, unconsented upload, sample execution).
- **high:** a security control missing on a reachable path.
- **medium:** a defence-in-depth gap, or a contract violation with limited impact.
- **low:** hygiene.

Owners follow LEDGER §2: foundation = Agent 1, ai = 2, intel = 3, staticanalysis = 4, rules = 5, deep = 6, sandbox = 7, frontend = 8, history = 9, `server.py`/`sentinel/app.py` = Lead.

All findings are **open**.

**There are no critical or high findings in phase 1.** In particular, no approval bypass, no sample execution, no argument injection, no host execution fallback, and no way to mark sandbox containment as verified was found.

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

### Notes, not filed as findings

- **Static tool identity is checked by file name only** (`staticanalysis/tools.py:79`). A renamed `python.exe` passes `validate_exe` as `capa.exe`. The user has to configure that path deliberately, and the hash is pinned afterwards. Design note for Agent 4.
- **[INFERENCE, not tested]** `analyzeHeadless.bat` runs through `cmd.exe` without `/D`, so a per-user `HKCU\…\Command Processor\AutoRun` would run first. Agent 6.
- **[INFERENCE, not tested]** `Get-AuthenticodeSignature` may fetch CRLs or certificates through Windows, outside `ctx.outbound` and ignoring `network.outbound_enabled`. It only runs in a user-started static job, and the static docs mention revocation data. Agent 4 and Lead.
- **`sandbox.start` is disabled but not `locked`** in policy, because locked actions can't have binders. The real gate is the code constant `CONTAINMENT_VERIFIED=False`, plus the class attributes, plus the policy. Nothing found can flip it (sandbox coverage above). Lead design note.
- **High-severity legacy rules accept exceptions.** `proc.signature_tampered`, `proc.system_name_path`, `proc.explorer_path` and `vt.detected` can all be excepted; each exception is scoped to one SHA-256 and needs approval. Policy question for the Lead and Agent 5.
- **The approval-issue guard is duck-typed** (any object with `route_name == "approvals.create"`). In-process code could also write the DB directly, so this was not filed.
- **Pre-existing, unchanged behaviour (not introduced by the upgrade):** the legacy `_ok_origin` checks the Host name but not the port, and legacy `GET /api/hash?path=` hashes any readable path for a token holder.

## 6. Release gate (phase 1; the UI gate is pending phase 2)

**Rule:** an open critical or high finding blocks the affected feature. Phase 1 has **none**, so no feature is blocked on that basis. The gate below also applies the contract's execution rule.

| Feature | Gate | Conditions |
|---|---|---|
| Legacy monitoring, scans, rules, exclusions | **Ship** | Unchanged behaviour verified (byte-identical with v1 attached). Fix QA-08 soon: an engine fault costs one live iteration. |
| v1 foundation (HTTP, auth, approvals, jobs, artifacts, audit) | **Ship** | Fix QA-02 and QA-01 before heavy concurrent use; the low items can follow. |
| AI explain: local provider | **Ship enabled** | |
| AI explain/chat/compare: cloud provider | **Ship disabled by default** (`network.outbound_enabled=false`, per-transfer approval with exact preview) | Fix QA-03, QA-22, QA-23 (redaction) and QA-21 before recommending cloud use; QA-15, QA-24 are low. |
| Intel lookups | **Ship disabled by default** (outbound off, per-lookup approval) | Fix QA-04 and QA-05 before relying on full-URL mode or rendering source text. |
| Static analysis (basic, advanced with optional tools) | **Ship** | Fix QA-31, QA-32, QA-33, QA-35; QA-01 as above. |
| Rule proposals and exceptions | **Ship** | Fix QA-06; QA-09, QA-25, QA-26 are low. |
| Deep analysis (local Ghidra decompile, references, compare) | **Ship enabled where Ghidra is configured** | Not verified with a real Ghidra. QA-34 is low. `deep.code_transfer` and `deep.reference_fetch` must stay disabled (they are; harden per QA-16). |
| Sandbox: status, backends, preflight, reports | **Ship (read-only)** | |
| Sandbox: execution (`sandbox.start`) | **MUST stay disabled** | Containment was not independently verified for any backend in this environment, and must never be certified from config or a UI label. Verified: it cannot be enabled via API, settings, env or DB. |
| History, timeline, baselines, exports, replay | **Ship** | QA-10, QA-18, QA-28, QA-30 are low. |
| Frontend (`ui/`) | **Pending phase 2** | |

## 7. Phase 2 (UI audit): pending

Not started. This waits for the lead's message that frontend pass 2 is merged and that `git merge main` is authorized. Planned work:
- Run `tsc -b`, `oxlint`, `vite build` and `bun test` in `ui/`.
- Static review for:
  - raw HTML or `dangerouslySetInnerHTML`; active links to untrusted URLs (including QA-05 and QA-27 sinks);
  - token handling (no URL, no localStorage);
  - the approval boundary (approvals only after explicit confirmation);
  - sandbox start always disabled with a reason;
  - fixtures kept out of the production bundle;
  - accessibility basics and large-list handling.
- Interactive behaviour will be marked "not tested (requires manual verification)", because browser automation is not allowed here.
