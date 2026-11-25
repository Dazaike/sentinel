# Agent 9 — History, baseline, timeline and evidence correlation

Read `01_SHARED_CONTRACT.md` and integrated contracts. Own local history/correlation, report export and replay. Do not alter core collection semantics or introduce background external traffic.

## Tasks
- Build unified timeline from existing monitoring/scans, static/research/AI evidence, rule decisions and sandbox events. Normalize UTC and source timestamps, show collection gaps, deduplicate conservatively, use PID + creation time, and distinguish correlation from causal proof.
- Implement user-approved versioned known-good baselines for executable identities, services, scheduled tasks, autoruns, signatures and available expected network context. Do not trust everything currently installed. Compare new observations with baseline; report added/removed/changed items, version/hash changes and stale exclusions; never auto-trust or apply rules.
- Add process ancestry and evidence graph data (files/processes, hash, publisher/cert, domains, connections, persistence, findings). Edges carry provenance, observation time and uncertainty. Use bounded graph queries and pagination. No inferred relationship presented as fact.
- Implement first-seen/last-seen tracking, update history, false-positive review journal, local watchlists tied to existing monitoring, detector health and coverage summaries. Watchlists notify locally only; no automatic external lookups or AI calls.
- Add investigation replay using saved immutable evidence through current rules or explicitly requested AI analysis; never execute sample again. Preserve original results and version comparisons. Implement safe local Markdown/JSON/HTML reports with source references, limitations, privacy redaction and optional raw-data inclusion only by explicit choice. No executable embedded content or external report resources.
- Coordinate Agent 8 frontend additions using typed fixtures and lead integration. Retention/disk limits should be visible; destructive cleanup requires consent.

## API ownership
`GET /investigations/:id/timeline`, `/investigations/:id/history`, `/investigations/:id/graph`, `/baselines`, `POST /baselines`, `/baselines/:id/compare`, `/investigations/:id/replay`, `/investigations/:id/export`, watchlist and detector-health handlers. Lead registers routes.

## Acceptance tests
Synthetic event stream with PID reuse, missing timestamps, duplicate observations, updated file hash and expired exclusion. Verify baseline review/approval, accurate graph provenance, replay without execution, safe report rendering and no outbound traffic while idle. Provide query performance results and UI contract examples.
