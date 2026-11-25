# Agent 7 — Isolated behavioral analysis and safety gate

Read `01_SHARED_CONTRACT.md`. Own sandbox session lifecycle, containment validation, telemetry normalization and escalation interface. This is the highest-risk feature. During development, use mocks and harmless fixtures only; do not detonate real malware or alter host security settings. Never treat Sandboxie as a VM-equivalent boundary.

## Tasks
- Define backend interface for capability inspection, preflight, prepared session, explicitly approved start, status/events, scoped stop, report and approved cleanup. No fallback to host execution. Detect installed Sandboxie-Plus/version and expose unsupported or unverified settings honestly. Keep launch disabled until independently verified isolation is available. Shared kernel, sandbox detection and incomplete telemetry are explicit limitations.
- Implement fail-closed preflight policy: verify backend health, dedicated session, unchanged registered artifact, mandatory network denial, no access to host credentials/documents, least privilege, no broad host mappings, resource/time limits and collector readiness. Unknown or unverifiable critical checks block start. Do not change security settings or broaden access to make a check pass.
- Require scoped single-use user authorization bound to sample hash, backend/config digest, session, duration and approved timeout behavior. Stop only the dedicated session; automatic timeout is part of explicit session approval. Separate cleanup approval, preserve evidence as configured. On restart reconcile state and block new execution until safe; never automatically resume.
- Build normalized telemetry for process ancestry, file/registry operations, network attempts, module activity and enforcement outcomes where supported; distinguish successful, blocked, missing and inferred. Store event IDs, timestamps, source and coverage gaps. Use benign fixtures and mocks for collector development. No false claim of network or kernel visibility.
- Produce evidence-based post-session report with incomplete observation warning; quiet behavior is not clean. Add VM/Windows Sandbox escalation recommendations for high-risk files. Initial backend policy: network off; simulated internet reserved for a dedicated isolated VM and not implemented as live host networking. No public internet mode in this release.
- Add configuration availability and session status interfaces for UI; avoid relying on AI to choose or change isolation.

## API ownership
`GET /sandbox/backends`, `POST /sandbox/preflight`, `/sandbox/sessions`, `/sandbox/sessions/:id/start`, `/:id/stop`, `/:id/cleanup`, `GET /sandbox/sessions/:id/events`, `/:id/report`. Lead registers routes.

## Acceptance tests
Mock backend for every lifecycle state, failed/unverified containment, changed artifact/config, replayed approvals, unauthorized start, unrelated-process stop prevention, timeout, telemetry loss, restart and cleanup. A harmless live test is optional only when authorized by the user's development environment and independently safe; otherwise report not verified and keep execution disabled. No real malware execution, no driver install, no security-setting changes. Deliver explicit capability/limitations matrix and release blockers.
