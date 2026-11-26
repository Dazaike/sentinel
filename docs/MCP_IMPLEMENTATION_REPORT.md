# MCP server: implementation report

Scope: make Sentinel usable as an MCP server by external agents (OMP, Claude Code, Codex, any MCP client) and by its own
autonomous agent. User documentation is in [`docs/mcp.md`](mcp.md); the gate's routes are in [`docs/api/mcp.md`](api/mcp.md).
This report covers what exists, how it was tested (with the real results of the runs listed), and what is not covered.

## What was added

| Area | Files | Notes |
|---|---|---|
| Gate (in process, stdlib only) | `sentinel/mcpgate/{__init__,migrations,catalog,service,routes}.py` | Migrations 1000-1099 (`mcp_calls`, `mcp_pending`, `mcp_events`, `mcp_clients`); seven `mcp.*` settings; `McpGate` (authorize / complete / pending / heartbeat / status / connection snippets / token rotation / self-test job); `/api/v1/mcp/*` routes; single-source tool `CATALOG`. |
| MCP server (outside `sentinel/`) | `sentinel_mcp/{client,runtime,envelope,tools_live,tools_modules,tools_investigation,tools_analysis,tools_remediation,resources,prompts,server,http_app,supervisor,selftest}.py`, `mcp_server.py`, `requirements-mcp.txt` (`mcp>=1.28,<2`) | FastMCP app, stdio and Streamable-HTTP transports, loopback client of the running Sentinel, HTTP supervisor and self-test. Kept outside `sentinel/` so the QA scans of that tree (`IdleEgressTests`, `SubprocessSourceScanTests`) pass with no allow-list change. |
| Wiring | `sentinel/app.py` (package + migration range), `sentinel/foundation/legacy.py` (`mcp_selftest` delegation only), `server.py` (`start_supervisor` after `start_v1()`, `mcp_selftest`) | |
| Agent | `sentinel/agent/service.py` | `is_active`, `agent_busy` (409) guard, workspace `<data>\agent-workspace`, per-run `.omp/mcp.json` for client `sentinel-agent`; `tests/agent/test_agent.py` updated for `--cwd`. |
| UI | `ui/src/features/settings/mcp/*` (Section, Status, Permissions, Connection, Activity, Pending, Test), `SettingsView.tsx`, `ui/src/lib/v1/{types,api}.ts`, `AiPanel.tsx` | Agent tab no longer hidden behind the AI-provider gate; Explain and Ask are gated individually. |
| Tests | `tests/mcpgate/test_gate.py`, `tests/mcp/{fixtures,test_server,test_transports}.py` | See below. |
| Docs | `docs/mcp.md`, `docs/api/mcp.md`, this report | |

Surface: 74 tools (53 read only, 18 investigation, 3 remediation) plus the pseudo tool `resources.read`; 8 resources and 5
resource templates; 6 prompts; three permission profiles; protocol `2025-11-25`.

## Tests

All are `unittest`, run from the repo root with Python 3.10 and `mcp` 1.28.1. The MCP-SDK tests skip themselves when `mcp` is not
importable.

### `tests/mcp/test_server.py` (35 tests, in process)

The real FastMCP app is driven through the SDK's in-memory client session. Backend: a real v1 app (`AppEnv`, every production
package, served on a loopback port), so authorization, pending approvals, audit and the v1 read routes are real. Only
`SentinelClient.legacy` is replaced, by `FixtureClient` (canned `/api/live`, module, hash and exclusion data, recording every
`/api/kill`), because `AppEnv` cannot serve the server.py-only endpoints.

- Registry: registered tools == `CATALOG` minus `resources.read`; every listed tool has `outputSchema`, correct tier annotations
  and a `pending_id` argument exactly when it needs approval.
- `tools/list` for each profile equals the policy-filtered catalog; remediation tools need individual enablement; per-tool
  disable; kill switch empties the list; a settings change takes effect on an already connected session.
- Denied calls: unlisted, remediation without enablement, unknown tool, bad arguments return `isError`; denied rows and
  `mcp.tool.denied` audit entries exist; nothing was created or killed.
- Envelopes and `basis`: system status, process list filters, process and tree, connections, scan modules (`not_run`), findings
  (stable 16-hex ids), string capping and `truncated`, prompt-injection text returned as data. `analyze_process_behavior`:
  ten checks with `confirmed`/`heuristic` basis; `suspicious`, `likely_malicious` (confirmed fail) and `benign_looking` cases.
- Remediation: `terminate_process` returns `approval_required` without calling `/api/kill`; an unapproved or different-argument
  `pending_id` is `pending_invalid`; after a person approves, the call kills exactly once; reuse fails; denied approvals never
  run; protected (`lsass.exe`, pid 4), stale-start and unknown pids are refused after approval; empty reason refused;
  `add_exclusion` / `remove_exclusion` follow the same flow; no catalog tool can approve.
- Job tools (a stand-in tool backed by a real Sentinel job): progress notifications arrive with increasing counters and stage
  messages; a client `notifications/cancelled` cancels the backend job and completes the call as `cancelled`; a patched 1 s
  limit completes the call as `timeout` and cancels the job; 8 concurrent calls all succeed with 8 `call` + 8 `finish` audit
  entries.
- Identity and audit: client name/version/transport recorded; a secret-looking argument is absent from `mcp_calls` and audit.
- Prompts: the 6 prompts list and render; each contains the labelling rule, the untrusted-data rule, the remediation rule and the
  report template; every backticked name in a prompt is a real tool, a real argument or a documented value.
- Resources: 8 resources + 5 templates list; each reads as JSON; the export resource returns the raw redacted report; reads are
  audited as `resources.read`; can be disabled; refused when MCP is off.

### `tests/mcp/test_transports.py` (20 tests, child processes)

- `SentinelClient` against a stub HTTP page: token scraped when none given; 401 refetches once and retries; a Sentinel restart
  with a new token is survived; legacy `403 {"error":"token"}` also refetches; a second 401 is an error, not a loop; page without
  token -> `sentinel_unreachable` with the `SENTINEL_TOKEN` hint; nothing listening -> `sentinel_unreachable`.
- Sentinel down, in process: `tools/list` still lists tools and a call returns `sentinel_unreachable` with a hint.
- stdio, real `mcp_server.py` child against `AppEnv`: hand-written JSON-RPC session (every byte on stdout is a JSON-RPC message,
  no traceback on stderr, audit row has client `raw-stdio`); SDK `stdio_client` end to end (initialize, list, call, prompts,
  resources, stdio heartbeat); `--selftest` protocol steps; `--help`.
- HTTP, real `--http` child on a free port: no/wrong/non-Bearer/near-miss token -> 401 with `WWW-Authenticate: Bearer`; bad
  Host -> 421 (checked before the token); bad Origin -> 403; correct bearer works; rejected requests produce one throttled
  `mcp.http.auth_failed` event without the token; SDK `streamablehttp_client` initialize + list + call + denied call; audit row
  has transport `http` and a session id; heartbeat makes Settings' status report the child's pid; refuses to start without
  `SENTINEL_MCP_HTTP_TOKEN` (exit 2).
- Watchdog: child exits (code 0) when `--parent-pid` is dead (real child, real second process killed). The "five failed health
  polls" rule and the reset after a success, plus `pid_alive`, are tested in process with a fake clock: waiting out five real
  polls in a child would add about 30 s.

### Runs

| Command | Result |
|---|---|
| `python -m unittest tests.mcp.test_server` | Ran 35 tests in ~20 s, OK |
| `python -m unittest tests.mcp.test_transports` | Ran 20 tests in ~27 s, OK |
| `python -m unittest tests.mcp.test_server tests.mcp.test_transports tests.mcpgate.test_gate` | Ran 119 tests in 56 s, OK |
| `python -m unittest discover -s tests/mcp -t .` | Ran 55 tests in 47 s, OK |
| `python -m unittest tests.qa.test_qa_outbound tests.qa.test_qa_static_deep tests.agent.test_agent` | Ran 81 tests in 18 s, OK (no allow-list edits) |

No leftover `mcp_server.py` processes or temp directories after the runs. The full `discover -s tests -t .` suite and the UI
checks (`tsc -b`, `oxlint`, `vite build`) were not run by this part of the work.

## Limitations

- **Not covered by automated tests**: `supervisor.py` (Sentinel spawning and restarting the HTTP child, backoff, token/port
  change restarts); the real `server.py` legacy endpoints (`/api/live`, `/api/kill`, ... are served by the fixture); token
  scraping from a real dashboard page (stub page only); `lookup_virustotal` end to end (needs a configured remote provider and
  an outbound approval; the generic pending flow is covered with `terminate_process` and the exclusions); the Settings UI,
  which is checked by hand; Sentinel's own agent actually loading `.omp/mcp.json` in `omp`.
- `AppEnv` cannot serve `GET /` or legacy routes, hence the fixture client and the stub page; this is documented in each test
  module's docstring.
- Cancellation of the in-memory session is driven by an explicit `notifications/cancelled` using the SDK session's next request id
  (`session._request_id`, a private attribute): the SDK client does not emit the notification when its awaiting task is cancelled.
- The SDK warns that `streamablehttp_client` is deprecated in favor of `streamable_http_client`; the tests use the name that the
  pinned `mcp>=1.28,<2` range provides.
- `tests/mcp` is a package named like the SDK. `discover -s tests -t .` and `unittest tests.mcp...` are fine; `discover -s tests`
  without `-t .` would put `tests/` on `sys.path` and make `import mcp` resolve to the tests (the repo's other test packages
  have the same property, e.g. `tests/ai`).
- Product limits (see `docs/mcp.md`, *Security model*): the layer is a policy and audit boundary for cooperating clients, not a
  sandbox against hostile local code, because Sentinel's token is readable from its own loopback page; prompt injection is
  mitigated, not eliminated; remediation is limited to terminate and exclusions.

## Deviations from the plan

- Live `level` is an int (-1..3) in `/api/live`, mapped to `high|med|low|info` by the tools; module tables use `columns`.
- The approval result is `{"ok": false, "status": "approval_required", "pending_id", "message", "error": {...}}` with
  `isError=false` (a request for approval is not an error).
- The `@tool` decorator lives in `sentinel_mcp/runtime.py`; `pending_id` is added to the public signature automatically for tools
  whose catalog entry needs approval.
- `terminate_process` refuses protected pids only after approval (the approval request cannot know the process state later);
  `analyze_process_behavior` counts a heuristic `fail` as three warnings; `hidden_window` and
  `persistence_entry_references_path` warn only for unsigned or staging-folder processes.
- The catalog has 74 tools plus `resources.read`, more than the plan's "about 60".
- Test layout: a shared `tests/mcp/fixtures.py` was added, and the watchdog's failed-health rule is tested in process (above).

## Bugs found

None in `sentinel/` or `sentinel_mcp/` while writing and running these tests; nothing was edited outside `tests/mcp/` and `docs/`.
