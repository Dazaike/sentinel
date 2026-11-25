# Agent 2 — AI analysis and Explain workflow

Read `01_SHARED_CONTRACT.md` and the integrated foundation contracts. Own AI adapters, evidence context construction, structured verdict validation, cost estimation and investigation chat backend. Coordinate with Agents 3–5 using interfaces, not competing edits.

## Tasks
- Build provider-independent interface for analyze, test connection, model discovery and estimate. Start with OpenAI-compatible local/cloud endpoints; optional native providers only if tested. Configurable model, endpoint, timeout, token limits, price, task routing and privacy classification. Provider discovery/test is explicitly user initiated. No cloud fallback. Store keys securely, never log them.
- Create an immutable context snapshot from selected process, connection or scan finding. Include available path, signature, publisher, version, PID/parent identity, command line, network links, hash, VT result, install-date estimate, persistence/memory findings, baseline rule and limitations. Record unavailable fields rather than inventing them.
- Separate trusted instructions and typed untrusted evidence. Redact local paths, command-line secrets, private identifiers and raw strings before cloud transfer. Use evidence IDs and source IDs; never give the model privileged tools. Validate model JSON, enum values, evidence links, lengths and proposal structure. Reject fabricated citations and model-only confirmed-malicious labels. Include supporting/contrary evidence, unknowns, qualitative confidence and actionable suggestions. No private chain-of-thought requests.
- Quick Explain uses local/cached evidence only unless user explicitly enables additional network activity. Add evidence-scoped chat and independent Compare Models; display disagreement without averaging. Integrate research/static results as optional evidence. Provide proposal suggestions as typed data to Agent 5, never apply them.
- Estimate tokens/time/cost before expensive work; enforce budget limits including retries. Unknown price stays unknown. Cache AI results using evidence digest, provider/model, prompt and schema version; distinguish runtime observations from artifact hash. Store usage and model provenance.

## API ownership
`POST /analysis/estimate`, `/analysis/explain`, `/investigations/:id/chat`, optional `/analysis/compare-models`, `GET /analysis/:id`, `/providers`, `/providers/:id/models`, `POST /providers/:id/test`, `/usage`. Return job handles, not blocking calls. Lead registers routes.

## Acceptance tests
Mock provider returns valid/invalid schemas, invented evidence IDs, injected strings, timeout, partial result, unknown price and secret-bearing command lines. Prove no rule mutation, no unapproved outbound request, no cloud fallback, no binary/code transfer without approval, and no cache reuse for changed context. Existing severity remains intact. Provide frontend examples and integration notes.
