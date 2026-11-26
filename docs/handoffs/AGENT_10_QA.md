# Agent 10 handoff: independent QA and security audit

## Status

- **Phase 1, backend and `server.py` integration: done.** The report is `SENTINEL_QA_SECURITY_REPORT.md`.
- **Phase 2, UI audit: pending.** It waits for the lead's message that frontend pass 2 is merged and that `git merge main` is authorized.

## What I delivered

All files are on branch `agent/10-qa`. I changed no product code.

**Report**
- `SENTINEL_QA_SECURITY_REPORT.md`: scope, environment, commands and results, the coverage matrix, findings QA-01 to QA-35, and the release gate.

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

**Helper scripts in `tests/qa/`**
These are not unit tests.
- `perf_static_store_contention.py`: slow measurement for QA-01, about 2.5 minutes.
- `close_race_child.py`: child process used by the QA-10 test.

## How the tests work

- **`test_ok_*`:** checks behaviour that is verified secure. These must keep passing.
- **`test_finding_*`:** asserts the secure or contract behaviour. Each one fails while its finding is open. After fixing a finding, rerun its test, which is named in the report's summary table.
- **Full run:** at the time of writing, the 35 finding tests are expected to fail. Every other test is expected to pass.

## Phase 1 results

- **Critical and high findings:** none.
- **Medium findings:** QA-01, QA-02, QA-03, QA-04, QA-05, QA-06, QA-31, QA-32, QA-33.
- **Gate:**
  - Sandbox execution must stay disabled, because containment was not independently verified.
  - Cloud AI and intel should ship disabled by default (outbound off), and the redaction gaps should be fixed before recommending them.
  - No feature is blocked on critical or high findings.

## Not verified here

- Real Ghidra or Java.
- Real sandbox backends.
- Authenticode on anything but generated fixtures.
- Browser and UI behaviour (phase 2: static review and `bun test` only).
- The CRL or certificate fetches Windows might make during the Authenticode check ([INFERENCE]).

## Proposed follow-ups for the lead

- **Assign owners** per the summary table in the report.
- **QA-10:** the history package needs a service `close()`.
- **QA-14:** this is a `server.py` (lead) fix.
- **QA-24:** decide whether `GET /providers/:id/models` should stay a GET.
