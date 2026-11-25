# Agent 1 — Backend architecture and infrastructure

Read `01_SHARED_CONTRACT.md`. You are the first, blocking agent. Implement the shared foundation with minimal disruption to Sentinel. No other feature agent should start until your contracts are integrated.

## Tasks
- Inspect current endpoints, monitoring, exclusion format, startup and storage. Document actual interfaces, existing tests, and migration constraints. Establish a compatibility layer for existing findings without altering detection semantics.
- Build investigation, artifact, observation, evidence, analysis, job, approval and audit repositories using SQLite migrations and transactional writes; preserve existing storage. Use versioned schemas, indexes, pagination, UTC, per-thread connections and safe restart handling.
- Implement a bounded job manager with progress stages, cancellation, partial results, timeouts and interrupted-job reconciliation. No automatic execution resume. Separate light and heavy queues; monitor remains independent. Expose authenticated polling/SSE interfaces; do not claim exact percentage without measurable progress.
- Implement centralized action policy, single-use scoped approvals and external-request audit hooks. Validate Host/Origin, body limits, schema, auth and sensitive actions. No tokens in URLs. Design adapters for secure credentials, redaction, provider registration and optional tools; avoid duplicating feature code.
- Implement local artifact registration, stable SHA-256 identity and process identity using PID + creation time; ensure evidence snapshots preserve collection time and missing data. Revalidate file identity for sensitive use; reject ambiguous or out-of-scope paths. No default persistent binary copies.
- Add consistent API errors, request IDs, audit events, migration/backup guidance, feature availability flags and safe defaults.

## API ownership
Implement route handlers/interfaces for `/investigations`, `/:id`, `/:id/evidence`, `/jobs`, `/jobs/:id`, `/jobs/:id/events`, `/jobs/:id/cancel`, `/approvals`, `/audit`, `/artifacts/:id`; lead handles root registration. Publish actual Python interfaces, schema definitions and ownership map for later agents. Ensure other agents can contribute migrations without conflicts (lead assigns final sequence).

## Acceptance tests
Existing endpoints remain compatible; authorization failure and cross-origin requests blocked; duplicate/stale approval fails atomically; jobs cancel and recover after restart; concurrent writes do not corrupt records; artifact changes invalidate authorization; monitoring stays responsive; idle network is unchanged. Test with fixtures and no live services. Deliver handoff and contract freeze.
