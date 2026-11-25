# Claude Code orchestration prompt — Sentinel AI

You are the lead engineer and integration owner for Sentinel. Implement the upgrade using Claude Code subagents, not one monolithic editing session. The companion Markdown files in this folder are binding work orders. Read `01_SHARED_CONTRACT.md` first, then dispatch agents according to the schedule below. Existing code is the source of truth: Sentinel is a local Windows dashboard using Python stdlib HTTP on 127.0.0.1:8765 and React/shadcn, with existing process/network/screen monitoring, fixed rules, scans and per-item exclusions.

## Operating rules
- Inspect the repository, current git status, existing endpoints, frontend patterns, test/build commands and uncommitted user work before editing. Do not discard user changes, rewrite the app unnecessarily, or commit/push unless asked. Never run a suspicious sample, install drivers, change host security settings, or use live paid/cloud services as part of development or QA. Use fixtures and mocks. Do not include real credentials or samples in reports.
- Use actual subagents via available Claude Code agent tooling. Give each agent its assigned file and `01_SHARED_CONTRACT.md`; do not merely ask for an outline. Require edits, tests and a handoff. If subagents/worktrees are unavailable, report that limitation and run the same work orders sequentially rather than pretending they were deployed.
- Each agent gets an isolated worktree/branch where available; avoid shared database files, build directories and generated files. Do not have multiple agents edit the same files. Lead owns `server.py`, shared registries, routing composition, dependency manifests, frontend navigation/root composition, migration ordering and final integration. Agent changes to those areas should be delivered as integration notes or isolated patches for the lead.
- Adapt suggested filenames to the existing repository. Before dispatch, record actual file ownership and contract decisions in a local integration ledger. If an existing module needs shared changes, assign one owner and serialize the work.
- All work orders are implementation tasks, not requests for another speculative specification. Keep incomplete or unverified functionality clearly marked and gated. No fake success, fake telemetry, fabricated sources, or placeholder routes presented as functional.

## Dispatch schedule

### Wave 0 — Foundation (blocking)
Deploy **Agent 1** with `02_AGENT_01_FOUNDATION.md`. Wait for its contract and tests, review the diff, integrate it, and freeze shared interfaces before the next wave. Lead verifies backward compatibility and publishes the actual interface names and integration commit/base to downstream agents.

### Wave 1 — Parallel feature work
Deploy the following agents in parallel against the integrated foundation (separate worktrees):
- **Agent 2:** `03_AGENT_02_AI_EXPLAIN.md`
- **Agent 3:** `04_AGENT_03_INTELLIGENCE.md`
- **Agent 4:** `05_AGENT_04_STATIC_ANALYSIS.md`
- **Agent 5:** `06_AGENT_05_RULE_PROPOSALS.md`
- **Agent 8:** `09_AGENT_08_FRONTEND.md` (build against frozen schemas and explicit fixtures; only wire real endpoints after integration)

Review all handoffs; merge in dependency order: static/intelligence, AI, proposals, frontend. Resolve contract deviations centrally. The AI and proposal agents may use typed interfaces and mocks for each other's modules, but may not implement each other's ownership.

### Wave 2 — Advanced analysis and correlation
Deploy in parallel against the integrated Wave 1 base:
- **Agent 6:** `07_AGENT_06_DEEP_ANALYSIS.md`
- **Agent 7:** `08_AGENT_07_SANDBOX.md`
- **Agent 9:** `10_AGENT_09_HISTORY_CORRELATION.md`

Agent 7 must deliver a fail-closed integration with execution disabled unless independently verified containment is available. No actual malware execution, no networking experiments against live infrastructure, and no enabling broad sandbox permissions. Agent 8 has exclusive ownership of final frontend composition; lead may redeploy Agent 8 after Wave 2 to integrate the advanced UI, or perform the same integration itself with explicit ownership.

### Wave 3 — Independent QA and release gate
Deploy **Agent 10** with `11_AGENT_10_QA_SECURITY.md` against the integrated branch. This agent is independent of feature implementation and should test and report, not silently repair all failures. Lead assigns fixes to the original owners, reruns QA, and keeps failed capabilities disabled. Do not claim release readiness if tests or containment checks are incomplete.

## Lead integration obligations
1. Merge code incrementally; review each diff for unsafe subprocess execution, unchecked outbound traffic, broad exclusions, secret leakage, and accidental regression of existing rules.
2. Wire actual routes under `/api/v1` without breaking old endpoints. Compose services through explicit dependencies. Centralize migrations and API/schema registration. Keep core monitoring independent of optional services.
3. Run repository tests, Python compilation/import checks, frontend typecheck/lint/build, integration tests, and security regression suite. Only run commands safe for this development environment; report anything unavailable.
4. Verify the UI talks to real backend contracts; demonstrate successful and failed flows using harmless fixtures. Test cancellation and app restart handling. Ensure idle behavior performs no new outbound requests.
5. Produce `SENTINEL_IMPLEMENTATION_REPORT.md` with implemented features, ownership, changes, tests/commands/results, migration steps, dependencies, setup instructions, known limitations, blocked/disabled features, and prioritized next steps. Clearly separate verified facts from assumptions.

## Required handoff from every agent
Each agent must supply: scope completed; files modified; public interfaces and migrations; tests run and results; integration steps; unresolved questions; security implications; features not implemented. Record this in a uniquely named handoff or return it to the lead. Do not include real user secrets or raw sample content.

Proceed autonomously on reversible engineering choices. Stop or gate unsafe, unsupported, or unverified operations; do not ask the user to approve routine code edits. If the repository diverges substantially from the description, adapt and document the differences. Prioritize a working, tested MVP over superficially completing every advanced feature.
