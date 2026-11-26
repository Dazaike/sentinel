# Changelog

All notable changes to Sentinel. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [v1.0.0] - 2026-11-26

First tagged release. It covers everything since the pre-upgrade baseline `884bc95` (the existing Sentinel snapshot) plus the
work that was in the working tree when the release was cut. Entries with a commit id come from history. Entries marked
*(release commit)* were uncommitted until the `release: v1.0.0` commit; they have no earlier commit to cite and are described
from their package docs (`docs/api/*.md`, `docs/mcp.md`, `docs/MCP_IMPLEMENTATION_REPORT.md`).

### Added

- **Foundation (v1 backend):** storage, HTTP layer, jobs, approvals, audit, artifacts, evidence and outbound policy
  (`b661ad0`, `b079f33`); `server.py` v1 hook (`993f77a`); legacy-compat suite that pins rules, exclusions and the legacy
  HTTP surface (`fa5bfc5`); integration ledger and frozen contracts (`35cb87b`, `53b9587`, `35ac244`).
- **Threat intelligence (`sentinel.intel`):** provider adapters, approved research jobs, citable sources, cache and
  `intel.reputation` evidence (`f332e68`); outbound cross-host redirect hardening (`2364054`).
- **AI explain (`sentinel.ai`):** provider-independent Explain, evidence-scoped chat, estimates, cache and usage
  (`f9754a6`); light worker pool of 4 (`e99529b`).
- **Rule proposals (`sentinel.rules`):** catalog adapter, hash-scoped proposals, previews, approval-bound exceptions,
  rollback and journal, with `server.py` hooks (`8cbc64c`, `a50d19a`).
- **Static analysis (`sentinel.staticanalysis`):** non-executing PE analysis in an isolated worker, Authenticode, optional
  external tools, API and tests (`53ad17f`, `1a4289a`); `history.storage_cleanup` action (`1a4289a`).
- **Deep analysis (`sentinel.deep`):** Ghidra headless adapter, function storage and search, references, artifact-vs-reference
  comparison (`4055ab0`, `34095fe`, `ca9d317`).
- **History (`sentinel.history`):** recorder hooks, timeline, baselines, graph, watchlists, replay and export (`f886c45`,
  `c22a2bb`).
- **Sandbox (`sentinel.sandbox`):** detection-only backends, fail-closed preflight, session state machine, approvals,
  telemetry and reports (`9da6297`, `72f26f3`).
- **React/shadcn investigation UI (`ui/`):** v1 client, investigations, AI, intel, static and rules screens, settings and
  audit (`80a2a7b`); reconciliation with the merged backends (`afda06d`, `5caf120`); deep analysis, sandbox lab and history
  screens with lazy-loaded views (`7c2619d`); provider source links limited to intel provider hosts (`fdc7549`).
- **End-to-end integration test** through `server.py`: explain, static, intel, cancel, sandbox, restart, no egress (`5dd3015`).
- **QA audit:** adversarial test suites, UI audit tests and the QA security report, over four phases (`624560e`, `047061f`,
  `c0c633c`, `2f0cbd2`, `e666c3a`); implementation report (`f56af6d`, `5886580`, `8a20a4e`, `d9a5268`).
- **MCP server** *(release commit)*: Sentinel exposed to MCP clients over stdio and Streamable HTTP. 74 tools (53 read only,
  18 investigation, 3 remediation), 8 resources, 5 resource templates, 6 prompts, three permission profiles. Backed by an
  in-process gate (`sentinel.mcpgate`, migrations 1000-1099, `/api/v1/mcp/*`) that authorizes, audits and approval-gates
  every call; the server itself lives in `sentinel_mcp/` and `mcp_server.py`. Needs `mcp>=1.28,<2`
  (`requirements-mcp.txt`); the core still runs on the Python standard library. See `docs/mcp.md`.
- **Triage** *(release commit)*: open-ended investigations with new `search` and `folder` target types, each a cancellable job
  with hard limits (`sentinel.triage`, migration 800). Deterministic matching; nothing is executed or sent anywhere. See
  `docs/api/triage.md`.
- **Autonomous agent** *(release commit)*: `sentinel.agent` (migration 900) runs the installed `omp` CLI headless against an
  optional investigation. Off by default (`agent.enabled`); it runs without per-action approval and outside Sentinel's
  approval, outbound-network and redaction pipeline. See `docs/api/agent.md` before enabling it.
- **AI reasoning levels** *(release commit)*: `reasoning` (`off`, `low`, `medium`, `high`, `xhigh`, `max`) on estimate, explain,
  chat and AI replay; bound into the cloud transfer approval; reasoning text stored as untrusted output (migration 101).
- **Sandboxie-Plus execution** *(release commit)*: the sandbox runs samples in one dedicated box (`SentinelLab`, network off,
  never as administrator), gated at run time by `service.gate()`; adds `GET /sandbox/status`,
  `GET /sandbox/preflight/:id` and `POST /sandbox/sessions/:id/reconcile`.
- **`POST /artifacts/upload`** *(release commit)*: raw-byte upload (max 256 MiB), streamed to the data directory and
  registered as an artifact.
- **`finding` targets for any text line** *(release commit)*: any line of a text module's output can be investigated, graded or
  not.
- **UI** *(release commit)*: new-investigation flow, triage and recommendation views, per-line detail view, MCP settings
  section (status, permissions, connection, activity, pending, test), Agent tab, sandbox setup and run flow.

### Changed

- **Sandbox** *(release commit)*: execution is live for Sandboxie-Plus; the committed `9da6297` backend was detection-only
  with execution disabled.
- **UI shell** *(release commit)*: header states Status, Live monitor, Antivirus and Access in words; Overview opens with a
  status sentence, one scan button and "Investigate" tiles; Scans rows open the same detail view as Overview items.
- **AI cloud approvals** *(release commit)*: bind the operation (`explain` or `chat`) and the reasoning level; an approval
  for one operation is refused by the other.
- **Static analysis tool children** now receive `USERNAME`, which FLOSS and vivisect need for `getpass.getuser`
  (`d254603`).

### Fixed

QA findings from the four-phase audit, by area (ids refer to `SENTINEL_QA_SECURITY_REPORT.md`):

- **Foundation:** QA-02, 03, 04, 10-13, 16, 17, 19-23, 28 (`7b079ec`); QA-40 to QA-43, redaction balance and backup pruning
  (`990dd55`); QA-53, linear-time redaction (`f2b0bbb`); QA-14, `v1_unavailable` carries `X-Request-Id` and small unread
  bodies are drained (`63304bc`); QA-38, CSP, `X-Frame-Options: DENY`, `nosniff` and `no-referrer` on the dashboard page
  (`0744896`); unread request bodies drained before early v1 error replies, fixing a Windows connection-reset flake
  (`f7f2b36`).
- **AI:** QA-15, 21, 24, 29 (`302856b`); QA-44 to QA-46, `\Z`-anchored model ids, cancel honoured in model discovery,
  U+2028/U+2029 dropped (`2c97e65`).
- **Intel:** QA-04, 05, 27 (`9556904`); `api_key` pattern rejects a trailing newline (`688b08c`); QA-47 to QA-49 (`9dcfac0`).
- **Static and deep analysis:** QA-01, 31, 32, 33, 35 and QA-34 (`c5c58f3`).
- **Rules:** QA-06, 08, 09, 25, 26 (`14cc9c5`); QA-51 and QA-52, hash cache identity (`53e195c`).
- **History:** QA-10, 18, 28, 30 (`cdce035`); QA-50, watchlist wildcards over multi-label public suffixes rejected (`89e44a6`).
- **Frontend:** QA-37 (`8dda0b2`); QA-39, bidi controls shown in the prefilled Static tab path input (`d3bea4c`).
- Two QA CSP tests isolated from a built `ui/dist` (`d6def7b`).

### Removed

- **Compare Models** *(release commit)*: route `/analysis/compare-models`, the `compare` estimate operation and approval
  parameter, job type `ai.compare` and feature flag `ai.compare_models`. Stored `ai.compare` analyses stay loadable and
  listable.

### Security notes

- The release commit replaces the author's home-directory paths in the handoff, ledger and report documents, in
  `modules/ir4.ps1` and in two test fixtures with placeholders. Earlier commits in this history still contain them.
