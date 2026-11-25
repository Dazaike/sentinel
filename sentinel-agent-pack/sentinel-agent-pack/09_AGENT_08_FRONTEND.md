# Agent 8 — React/shadcn investigation UI

Read `01_SHARED_CONTRACT.md` and frozen backend contracts. Own frontend feature components, typed API client extensions and integration with existing pages. Lead owns root navigation/composition unless delegated. Avoid backend edits. Build against fixtures first, then verify real endpoints with lead.

## Tasks
- Add Explain action to applicable process, connection and finding views. Preserve current severity and per-item exclusion behavior. Open resizable investigation drawer with overview, evidence, research, static, behavior, timeline, rules and history tabs, hiding or disabling unsupported capabilities with clear reasons.
- Build investigation list, filters, review state, evidence provenance links, contradictory evidence, unknowns, source citations, model/version and cache freshness. Show rule severity separately from qualitative AI verdict and evidence completeness; do not fabricate scores or progress.
- Implement analysis job UX: stage-based progress, cancel, partial failure, retry only within approved budget, stale result handling, estimated cost/time and sensitive-transfer preview. Explicit local/cloud labeling, local-only option, provider settings and test action. Do not store API keys in browser storage or use auth tokens in URL parameters.
- Build rule proposal preview, affected findings, approval, reject, rollback and expiry. Require explicit confirmation when approving changes; never accept on model response or drawer open.
- Implement file analysis tables, imports/strings/capabilities, deep function viewer, reference comparison and sandbox lab UI in a second pass after advanced contracts integrate. Sandbox UI must remain disabled on missing or failed preflight and never imply containment is guaranteed. Approval shows exact target/backend/time/network policy; cleanup separate. No mock success in production.
- Add responsive layout, keyboard navigation, accessible focus/labels, density options consistent with app, virtualized logs, searchable tables, copyable safe values, loading/error/empty states. No glow, blur, bouncing or gratuitous animations. Use restrained shadcn design. Escape untrusted content; no raw HTML, active extracted links or executable previews.

## Acceptance tests
Typecheck, lint and build; component or browser tests according to repo. Test evidence rendering, invalid/stale API responses, auth, job cancel, approval boundaries, disabled sandbox, redacted payload preview, no external auto-fetch, responsive and keyboard use. Fixtures are dev/test only. Document screens and backend dependencies; coordinate final root/nav integration.
