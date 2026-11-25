# Agent 6 — Decompilation and official-build integrity comparison

Read `01_SHARED_CONTRACT.md` and integrated static-analysis contracts. Own optional deep analysis and defensive reference comparison. The goal is to understand security-relevant differences, not produce bypass patches or weaponizable code.

## Tasks
- Integrate configured Ghidra headless tooling for supported PE files with fixed local analysis scripts, constrained isolated workers, no sample execution, bounded output, cancellation, timeouts and separate temporary projects. Report tool availability/version and unsupported formats. Optional .NET adapter only if time and tests allow; do not claim source reconstruction is exact.
- Store structured function metadata, selected pseudocode, cross-references and relevant capability links. Provide pagination/search and local function selection. Treat pseudocode as untrusted; do not transmit to cloud without separate exact-scope approval. Send minimal selected evidence for AI interpretation through Agent 2 rather than entire program by default. No automatic code repair or patch output.
- Implement reference registration for manually supplied verified builds; optional user-approved retrieval only from trusted official sources with documented provenance, version, architecture, channel, signature and checksum when available. No installer execution, arbitrary extracted-URL fetching or suspicious sample downloads. Return reference unavailable or low comparability when appropriate.
- Compare file hashes, metadata, sections, imports/exports, strings, embedded objects, capability differences and function-level similarity where tooling supports it. Account for architecture/build/channel/compiler differences and report uncertainty. Clearly define matching denominator; similarity is not maliciousness probability. Highlight security-relevant changes without creating license-bypass instructions.
- Cache by both content hashes + tool versions/settings; preserve reference provenance, report limitations and cancellation/partial outputs. Integrate outputs as evidence for investigation, not automatic verdict.

## API ownership
`POST /analysis/decompile`, `/analysis/compare`, `/references/register`, `GET /artifacts/:id/functions`, `/artifacts/:id/functions/:function_id`, `/comparisons/:id`. Lead registers routes.

## Acceptance tests
Use two harmless fixture builds with controlled changes and mocked Ghidra output. Verify missing reference/tool, mismatched architecture/version, partial analysis, cancellation, identity mutation, raw code transfer denial and no sample execution. Document actual tool integration constraints and what remains gated.
