# Agent 10 handoff: independent QA and security audit

## Status

- **Phase 1, backend and `server.py` integration: done.** The report is `SENTINEL_QA_SECURITY_REPORT.md`.
- **Phase 2, UI audit of frontend pass 2: done.** Merged `main` at `78655d9`; results are in the report (§3.3, the Frontend rows of §4, QA-37, QA-38, §6 Frontend line, §7).
- **Phase 3, fix-round re-verification: done** on `main` `5357369`: 34 findings verified-fixed, 3 partially fixed (QA-03, QA-04, QA-37), 0 still open; 14 new findings QA-39 to QA-52 (3 medium, 11 low, none critical or high). Report §3.4, §5 (phase 3 tables), §6 (final gate), §8 (verification history).

## What I delivered

All files are on branch `agent/10-qa`. I changed no product code.

**Report**
- `SENTINEL_QA_SECURITY_REPORT.md`: scope, environment, commands and results, the coverage matrix, findings QA-01 to QA-52 with phase 3 statuses, the final release gate and the verification history.

**Unit tests in `tests/qa/`**
These run with stdlib unittest and are picked up by `python -m unittest discover -s tests -t . -v`.

| File | Area |
|---|---|
| `test_qa_http.py` | Host, Origin, auth, body, path and pagination checks; route fuzzing; SSE |
| `test_qa_legacy.py` | `server.py` hooks, v1 isolation, migrations, restart, DB concurrency and locking, latency, close race |
| `test_qa_approvals.py` | Every approval owner: replay, scope, stale, expiry, session, concurrency, disabled actions |
| `test_qa_outbound.py` | SSRF, credential leakage, DPAPI unavailable, redaction, fallback and budgets, idle egress, caps |
| `test_qa_content.py` | Adversarial content, prompt construction, exports, intel sanitizing |
| `test_qa_history.py` | PID reuse, replay, recorder non-blocking, watchlist and FP review, storage cleanup |
| `test_qa_static_deep.py` | PE fuzzing, worker isolation, tool pinning, BatBadBut, cache invalidation, TOCTOU, no execution |
| `test_qa_sandbox.py` | No process creation, fail-closed preflight, scoped stop, restart, containment cannot be flipped |
| `test_qa_rules.py` | Proposal validation, narrow scope, expiry and rollback, hook fail-open, audit |
| `test_qa_ui_serving.py` | Phase 2: how `server.py` serves the UI page (foreign Host, caching, `/assets/` traversal, CSP and anti-framing) |
| `test_qa_fixround_foundation.py` | Phase 3: foundation and `server.py` fixes (job lock reaper, redaction, token-in-URL, nesting, outbound origin and fec0, backups, CSP); QA-40 to QA-43 |
| `test_qa_fixround_static_rules.py` | Phase 3: static/deep fixes (batched store, pinning and `artifact_in_use`, entropy, markers) and rules fixes (validation, hooks, off-thread hashing, non-exceptable rules); QA-51, QA-52 |
| `test_qa_fixround_ai_intel_history.py` | Phase 3: AI (approval binding, key schema, D9 discovery, prompt), intel (allow-list, sanitizer) and history (close/join, cleanup target, exports, watchlist) fixes; QA-44 to QA-50 |

**UI tests in `ui/src/qa/`** (phase 2; run with `bun test` from `ui/`)

| File | Area |
|---|---|
| `qa_ui.test.tsx` | Adversarial rendering of evidence and every pass 2 view (captured responses with hostile text and `javascript:` URLs), provider-link policy, bidi controls (QA-37), source guards (HTML sinks, links, storage/logging, `userConfirmed`/`issueApproval` call sites, D9 model discovery, fixtures behind `import.meta.env.DEV`), token header-only for SSE and polling, sandbox Start gate, export Blob download |

**Helper scripts in `tests/qa/`**
These are not unit tests.
- `perf_static_store_contention.py`: slow measurement for QA-01, about 2.5 minutes.
- `close_race_child.py`: child process used by the QA-10 test.

## How the tests work

- **`test_ok_*`:** checks behaviour that is verified secure. These must keep passing.
- **`test_finding_*`:** asserts the secure or contract behaviour. Each one fails while its finding is open. After fixing a finding, rerun its test, which is named in the report's summary table.
- **Full run (after phase 3):** every phase 1–2 `test_finding_*` passes (all fixed or the reported case fixed). The 15 phase 3 `test_finding_*` methods in `tests/qa/test_qa_fixround_*.py` and QA-39's test in `ui/src/qa` fail while their findings are open. Every other test is expected to pass.
- **Changed on the lead's request (phase 2):** `test_qa_static_deep.WorkerIsolationTests.test_ok_worker_timeout_on_amplified_input_is_typed` became `test_ok_worker_timeout_on_large_valid_input_is_typed`. The QA-31 fix makes the amplified file fast to parse, so the test now forces the typed `worker_timeout` with a valid 32 MiB PE and a 0.25 s limit.

## Phase 1 results

- **Critical and high findings:** none.
- **Medium findings:** QA-01, QA-02, QA-03, QA-04, QA-05, QA-06, QA-31, QA-32, QA-33.
- **Gate:**
  - Sandbox execution must stay disabled, because containment was not independently verified.
  - Cloud AI and intel should ship disabled by default (outbound off), and the redaction gaps should be fixed before recommending them.
  - No feature is blocked on critical or high findings.

## Phase 2 results

- **Commands:** `tsc -b` clean; `oxlint` 0 errors and 10 warnings, all pre-existing; `vite build` passes (main chunk 387 kB) and the bundle has 0 fixture markers; `bun test` gives 280/280 before the QA file and 296 pass, 1 fail (QA-37) with it. `tests.qa.test_qa_ui_serving` has 3 tests with 1 failure (QA-38).
- **New findings:**
  - QA-38 (medium, Lead): the UI page carries the session token but has no CSP and no anti-framing header, so the approval dialogs can be clickjacked.
  - QA-37 (low, Agent 8): bidi control characters from samples are rendered raw, which allows extension spoofing.
- **Passed:**
  - No raw-HTML sink.
  - No active non-provider link, even with hostile data.
  - The token is sent only in headers, including SSE and polling.
  - Approvals are issued only from dialog confirm handlers.
  - Sandbox Start is always disabled, with the reason shown.
  - Exports are saved only through a Blob.
  - D9 is respected.
  - Fixtures are dev-only.
  - Lists are bounded.
  - No score or progress value is fabricated.
- **Frontend gate:** Ship. Fix QA-38 before relying on cloud AI or intel approvals day to day. Interactive behaviour was not tested and needs a manual pass by the user.

## Phase 3 results

- **Reruns:** full Python suite before the phase 3 files: 746 tests OK (QA tests untouched by the fix branches); QA-10 race OK ×3; QA-01 perf script longest write tx 0.30 s (was 150.83 s); UI tsc clean, oxlint 0 errors, build OK with no fixture code, `bun test` 306/306.
- **New findings:**
  - Medium: QA-41 (redaction still misses curl `-uuser:pass`, camelCase secret names and Windows plaintext password command lines; Agent 1), QA-47 (intel full-URL `;jsessionid=` path parameters sent; Agent 3), QA-52 (rules hash cache keyed by size+mtime; Agent 5).
  - Low: QA-39 (8), QA-40, QA-42, QA-43 (1), QA-44, QA-45, QA-46 (2), QA-48, QA-49 (3), QA-50 (9), QA-51 (5).
- **Final gate:** no feature blocked. Sandbox execution must stay disabled. Cloud AI and intel ship disabled by default; fix QA-41 and QA-47 before recommending them. Fix QA-52 before relying on hash-bound exceptions where samples can rewrite excepted files.

## Not verified here

- Real Ghidra or Java.
- Real sandbox backends.
- Authenticode on anything but generated fixtures.
- Browser and UI interaction: phase 2 used static rendering, source review and `bun test` only. Clicks, focus, dialogs, drawer resizing, mobile layout and the real export download need a manual check by the user.
- The CRL or certificate fetches Windows might make during the Authenticode check ([INFERENCE]).

## Proposed follow-ups for the lead

- **Assign owners** for QA-39 to QA-52 per the phase 3 table in the report §5.
- **Medium first:** QA-41 (Agent 1), QA-47 (Agent 3), QA-52 (Agent 5).
- **Manual UI pass by the user:** real rendering under the new CSP, approval dialogs, drawer resize, focus, mobile layout, export download.
