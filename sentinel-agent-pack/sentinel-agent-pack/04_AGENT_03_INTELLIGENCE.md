# Agent 3 — Threat intelligence and cited research

Read `01_SHARED_CONTRACT.md` and foundation contracts. Own bounded research service and intelligence providers; do not grant the AI arbitrary browsing or command capabilities.

## Tasks
- Build provider adapters for VirusTotal hash/domain/IP lookup and optional vendor/release search, MalwareBazaar, URLhaus or AbuseIPDB where configured and permitted. Support user-selected providers and explicit manual refresh; integrate existing VT scanner rather than duplicating it. Do not implement sample downloads or automatic uploads to reputation services.
- Normalize source metadata (URL, title, retrieval/publication dates, excerpt, digest, trust classification, provider, supported evidence refs); deduplicate results and preserve contradictions. Source IDs must be independently resolvable. Distinguish vendor statements from verified binary identity; IP reputation and shared CDN use are not proof of compromise.
- Use safe outbound transport for configured destinations: HTTPS by default, strict URL parsing, DNS/address validation and protections against redirects, loopback/private/link-local addresses, SSRF and rebinding. Prefer fixed provider endpoints; use passive lookups for suspicious indicators, never open extracted URLs or execute fetched content. Bound requests, response size, redirects and latency. Sanitize content and treat it as untrusted.
- Add caching by normalized indicator/provider/version; TTL defaults configurable (file reputation 24h, network 6h, general product research 7d); show stale results and quota/rate-limit failures. No automatic refresh or hidden requests. Audit requests with purpose and safe transfer metadata; no secrets.
- Produce evidence for Agent 2 and Agent 6 with reliable source links, verified reference provenance when available, and explicit limitations. If no search provider is configured, report unsupported rather than fabricate results. For binary submission, retain separate consent design but leave upload disabled unless privacy policy and destination handling are implemented and tested.

## API ownership
`POST /analysis/research`, `GET /intelligence/sources/:id`, `GET /intelligence/providers`, cache status for research; publish typed lookup and source interfaces to AI and deep analysis. Lead registers routes.

## Acceptance tests
Mock provider responses and rate limits, missing credentials, conflicting sources, stale cache, malformed URLs, unsafe redirects/address resolution, secret redaction and oversized content. Verify no extracted malicious URL is fetched, no binary uploaded, no calls while idle, and no fabricated citations. Document required configuration and provider terms/limitations.
