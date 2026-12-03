# Changelog

All notable changes to Sentinel. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [v1.0.1] - 2026-12-03

Entries marked *(release commit)* were uncommitted until the `release: v1.0.1` commit.

### Added

- **Home network inventory (`sentinel.lan`, migration 1100)** *(release commit)*: Scans → Home network lists the devices
  on the PC's LAN/Wi-Fi /24. It uses a ping sweep, the ARP table (`modules/lan.ps1`), reverse DNS and a TCP probe of 20
  well-known ports, and refuses non-private ranges. Each device gets a heuristic camera/microphone flag based on vendor
  and open ports. User-given names and notes are kept between scans, and devices first seen in the latest scan are
  tagged new. Routes live under `/api/v1/lan/*`.
- **MAC vendor lookup** *(release commit)*: new approval action `lan.vendor_lookup`. It needs `network.outbound_enabled`
  and a single-use approval per batch, and it sends only 3-byte OUIs of non-randomized MACs to `api.macvendors.com`.
  Results are cached.
- **MCP tools** *(release commit)*: `list_lan_devices` (read only), plus `scan_lan` and `name_lan_device`
  (investigation). The server now has 77 tools. Vendor lookup is available in the UI only.
- README and MIT license (`bdf73bd`).

## [v1.0.0] - 2026-11-26

First tagged release. It covers everything since the pre-upgrade baseline `63a6d57` (the existing Sentinel snapshot) plus the
work that was in the working tree when the release was cut. Entries with a commit id come from history. Entries marked
*(release commit)* were uncommitted until the `release: v1.0.0` commit; they have no earlier commit to cite and are described
from their package docs (`docs/api/*.md`, `docs/mcp.md`, `docs/MCP_IMPLEMENTATION_REPORT.md`).

### Added

- **Foundation (v1 backend):** storage, HTTP layer, jobs, approvals, audit, artifacts, evidence and outbound policy
  (`82ca0f9`, `2a1732f`); `server.py` v1 hook (`58c5d35`); legacy-compat suite that pins rules, exclusions and the legacy
  HTTP surface (`804e7ad`); integration ledger and frozen contracts (`da55d7a`, `943e0b5`, `143c59e`).
- **Threat intelligence (`sentinel.intel`):** provider adapters, approved research jobs, citable sources, cache and
  `intel.reputation` evidence (`b5c1399`); outbound cross-host redirect hardening (`9fad763`).
- **AI explain (`sentinel.ai`):** provider-independent Explain, evidence-scoped chat, estimates, cache and usage
  (`34a0bec`); light worker pool of 4 (`959d29a`).
- **Rule proposals (`sentinel.rules`):** catalog adapter, hash-scoped proposals, previews, approval-bound exceptions,
  rollback and journal, with `server.py` hooks (`ff0d850`, `8b0746a`).
- **Static analysis (`sentinel.staticanalysis`):** non-executing PE analysis in an isolated worker, Authenticode, optional
  external tools, API and tests (`e7aaf54`, `9a83e96`); `history.storage_cleanup` action (`9a83e96`).
- **Deep analysis (`sentinel.deep`):** Ghidra headless adapter, function storage and search, references, artifact-vs-reference
  comparison (`a7a8f38`, `c031d0a`, `81abc30`).
- **History (`sentinel.history`):** recorder hooks, timeline, baselines, graph, watchlists, replay and export (`621bd47`,
  `03563d7`).
- **Sandbox (`sentinel.sandbox`):** detection-only backends, fail-closed preflight, session state machine, approvals,
  telemetry and reports (`9428c77`, `a20fb02`).
- **React/shadcn investigation UI (`ui/`):** v1 client, investigations, AI, intel, static and rules screens, settings and
  audit (`48789bf`); reconciliation with the merged backends (`c30929b`, `645b0ac`); deep analysis, sandbox lab and history
  screens with lazy-loaded views (`73e1188`); provider source links limited to intel provider hosts (`05b4066`).
- **End-to-end integration test** through `server.py`: explain, static, intel, cancel, sandbox, restart, no egress (`53fec6b`).
- **QA audit:** adversarial test suites, UI audit tests and the QA security report, over four phases (`dda2c54`, `db3cd59`,
  `355a96a`, `b1856af`, `4a8578b`); implementation report (`641447e`, `308d5dc`, `618f6ad`, `b80301b`).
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

- **Sandbox** *(release commit)*: execution is live for Sandboxie-Plus; the committed `9428c77` backend was detection-only
  with execution disabled.
- **UI shell** *(release commit)*: header states Status, Live monitor, Antivirus and Access in words; Overview opens with a
  status sentence, one scan button and "Investigate" tiles; Scans rows open the same detail view as Overview items.
- **AI cloud approvals** *(release commit)*: bind the operation (`explain` or `chat`) and the reasoning level; an approval
  for one operation is refused by the other.
- **Static analysis tool children** now receive `USERNAME`, which FLOSS and vivisect need for `getpass.getuser`
  (`478dd00`).

### Fixed

QA findings from the four-phase audit, by area (ids refer to `SENTINEL_QA_SECURITY_REPORT.md`):

- **Foundation:** QA-02, 03, 04, 10-13, 16, 17, 19-23, 28 (`bd7040f`); QA-40 to QA-43, redaction balance and backup pruning
  (`b821192`); QA-53, linear-time redaction (`68af354`); QA-14, `v1_unavailable` carries `X-Request-Id` and small unread
  bodies are drained (`078e463`); QA-38, CSP, `X-Frame-Options: DENY`, `nosniff` and `no-referrer` on the dashboard page
  (`8a3c940`); unread request bodies drained before early v1 error replies, fixing a Windows connection-reset flake
  (`7b8fc5f`).
- **AI:** QA-15, 21, 24, 29 (`4c4d7ae`); QA-44 to QA-46, `\Z`-anchored model ids, cancel honoured in model discovery,
  U+2028/U+2029 dropped (`7fc6b2a`).
- **Intel:** QA-04, 05, 27 (`9d60f51`); `api_key` pattern rejects a trailing newline (`5fa88f4`); QA-47 to QA-49 (`b7c4343`).
- **Static and deep analysis:** QA-01, 31, 32, 33, 35 and QA-34 (`c922391`).
- **Rules:** QA-06, 08, 09, 25, 26 (`69639b3`); QA-51 and QA-52, hash cache identity (`ca4f0d5`).
- **History:** QA-10, 18, 28, 30 (`b38062a`); QA-50, watchlist wildcards over multi-label public suffixes rejected (`991bf2f`).
- **Frontend:** QA-37 (`c761d40`); QA-39, bidi controls shown in the prefilled Static tab path input (`bc09698`).
- Two QA CSP tests isolated from a built `ui/dist` (`69dfed0`).

### Removed

- **Compare Models** *(release commit)*: route `/analysis/compare-models`, the `compare` estimate operation and approval
  parameter, job type `ai.compare` and feature flag `ai.compare_models`. Stored `ai.compare` analyses stay loadable and
  listable.

### Security notes

- The release commit replaces the author's home-directory paths in the handoff, ledger and report documents, in
  `modules/ir4.ps1` and in two test fixtures with placeholders. Earlier commits in this history still contain them.
