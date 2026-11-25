# Agent 4 — Non-executing static file analysis

Read `01_SHARED_CONTRACT.md` and foundation contracts. Own basic/advanced static analysis and optional tool adapters. Never execute an analyzed file. Do not download suspicious samples or use real malware in development.

## Tasks
- Register supported file identities, validate sizes/format, record hashes, PE headers, architecture, sections, entropy, imports/exports, resources metadata, ordinary strings and extracted network indicators. Implement bounded parsing and safe failure for malformed or oversized files. Treat parsers as an attack surface; isolate tools using least privilege and constrained workers. Avoid raw binary copies by default.
- Reuse or implement Authenticode observation through existing safe Windows facilities; distinguish valid, invalid, unsigned, unverified and offline/revocation limitations. Do not treat valid signatures as proof of safety. Keep installation time an estimate with provenance.
- Integrate optional capa, FLOSS, Detect It Easy, YARA where present, using fixed argument templates, verified configured tool paths, no shell, bounded output/time/resource limits and explicit tool/version metadata. Core must still start without tools. No automatic installations or rule downloads.
- Classify capabilities (injection, keyboard monitoring, screen capture, cryptography, persistence, network, credential access, process creation, privilege/security-sensitive behavior) at the level supported by evidence. Distinguish imported, referenced, inferred and observed; do not produce operational malware instructions. Flag possible packing as uncertain, not a malicious verdict.
- Normalize result schema for imports/strings/sections/capabilities and evidence refs. Cap and paginate output, sanitize text, keep raw strings local by default. Cache by SHA-256, tool/version/settings and analysis level. Revalidate bytes for each job to prevent stale identity.
- Provide tool health/test interfaces and integration docs for Agent 6. Do not own decompilation or comparison.

## API ownership
`POST /analysis/static`, `GET /artifacts/:id/static`, `GET /artifacts/:id/strings`, `GET /artifacts/:id/capabilities`, optional tool health handlers under `/tools`. Lead registers routes.

## Acceptance tests
Use harmless compiled fixture or synthetic PE data. Test malformed headers, extreme sizes, malicious-looking strings/filenames, unavailable tools, timeout, output limits, cache invalidation, and unsupported formats. No sample execution, external calls or unsafe subprocess interpolation. Provide representative sanitized fixture output for frontend.
