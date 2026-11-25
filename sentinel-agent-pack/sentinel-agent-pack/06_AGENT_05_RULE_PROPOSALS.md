# Agent 5 — Rule proposals, exclusions and rollback

Read `01_SHARED_CONTRACT.md` and foundation contracts. Own proposal validation, rule compatibility adapter and impact previews; existing deterministic rules are authoritative. Coordinate integration with the lead and Agent 2.

## Tasks
- Inspect actual rule IDs, matching semantics and per-item exclusions. Preserve every existing rule and baseline severity. Implement typed proposal types for narrowly scoped file/rule exceptions, severity adjustments and new/refined detection predicates where supported by the deterministic engine. No arbitrary Python, scripts or executable model output.
- Validate allowed fields, operators, value types and scopes. Default to exact verified hash + existing rule ID, optional additional identity conditions. Reject broad directory/name/publisher allowlists and suppress-all patterns; reject unsupported predicates, core scanner disabling and unverified identities. If existing engine cannot safely express a proposal, return unsupported.
- Implement dry-run impact against current and historical findings, reporting affected counts, examples and limitations; do not promise zero future impact. Store proposal revision, evidence IDs, source model, expiry and proposed changes. Display original and proposed rule semantics.
- Accept only through explicit scoped approval bound to exact proposal, preview and current rule revision. Apply transactionally; retain original finding, suppression status, audit log and rule revision. Default expiring exceptions; invalidate on hash change. Provide rejection, expiry and reversible rollback; ensure changes never silently re-enable broad unsafe behavior.
- Retain excluded observations for correlation and history. Existing user-created exclusions must continue working. Agent 9 can consume rule revisions and false-positive review events through stable interfaces.

## API ownership
`GET /rule-proposals`, `POST /rule-proposals`, `/:id/preview`, `/:id/accept`, `/:id/reject`, `/rules/:id/rollback`. Lead registers routes; AI may submit proposal data but cannot authorize acceptance.

## Acceptance tests
Legacy detection parity; malicious/injected model proposals rejected; hash-specific exception affects only intended rule; unrelated rules remain active; stale preview/revision and replayed approval blocked; expiry and rollback restore behavior; original findings retained. Provide frontend fixtures and explain limitations of legacy matching.
