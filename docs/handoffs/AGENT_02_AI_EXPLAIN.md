# Agent 2 handoff: AI analysis and Explain workflow

Branch `agent/02-ai`, worktree `C:/Users/user/sentinel-wt/a02`, based on the Wave 1 base (`lead: freeze foundation contract for Wave 1`).

## Scope completed

- Provider-independent interface (`analyze` via chat completions, connection test, model discovery, estimate) with an
  OpenAI-compatible adapter. Locality derived from the endpoint (loopback -> local / `configured_local`; anything else ->
  cloud / HTTPS / `public`). No fallback between providers; AI requests never follow redirects (`max_redirects=0`).
- Provider config (name, endpoint, default model, timeout, max output tokens, per-Mtok pricing with null = unknown,
  enabled, json_mode). API keys only via `POST /providers` `api_key` -> `ctx.credentials` (`ai.provider.<id>`, D7).
  Keys are dropped when the endpoint origin changes.
- Immutable context snapshot from investigation evidence (process/connection/finding/artifact observations plus any
  intel/static/rules/history evidence), typed subject fields with evidence IDs, explicit `unavailable` list. `ai.*` and
  `deep.*` evidence never enter a context; code/byte-like keys are stripped.
- Prompting with trusted instructions separate from an escaped JSON evidence block; cloud payloads fully redacted with
  `ctx.redactor`; fields sent/redacted recorded; no chain-of-thought requests.
- Output validation with `sentinel.foundation.schema` (enums, caps, control/bidi stripping, unknown-key pruning),
  fabricated-reference policy, structural Proposal check (stored, never applied), one bounded JSON retry within budget,
  typed failures, partial results.
- Quick/deep Explain (evidence only, never research), evidence-scoped chat with history, Compare Models (independent,
  disagreements listed, never averaged), `ai.interpretation` evidence rows, estimates (tokens/time/cost), pre-flight and
  retry budget enforcement, cache, usage endpoint.
- `ai.cloud_transfer` binder: redacted payload digest + provider/model/endpoint + budget caps; consumed in endpoints;
  jobs re-verify the consumed binding and each approval backs one job.

## Files

- `sentinel/ai/__init__.py` — package contract (`MIGRATIONS`, `init`, `register`, `features`).
- `sentinel/ai/migrations.py` — migration 100 `ai_core`.
- `sentinel/ai/providers.py` — endpoint/locality derivation, `ProviderStore`, `OpenAICompatibleAdapter`.
- `sentinel/ai/context.py` — `ContextBuilder`.
- `sentinel/ai/prompts.py` — prompt text and builders.
- `sentinel/ai/validation.py` — output schemas and validation policy.
- `sentinel/ai/estimate.py` — token heuristic, cost, budget caps.
- `sentinel/ai/service.py` — planning, binder, jobs, cache, storage, usage.
- `sentinel/ai/schemas.py`, `sentinel/ai/routes.py` — HTTP schemas and routes.
- `tests/ai/` — `helpers.py`, `test_providers.py`, `test_explain.py`, `test_cloud.py`, `test_chat_compare.py`, `test_units.py`.
- `docs/api/ai.md`, this file.

No foundation, `sentinel/app.py`, `tests/support/**` or `server.py` changes.

## Public interfaces and migrations

- Routes (all `/api/v1`): `GET/POST /providers`, `GET /providers/:id`, `POST /providers/:id/delete`,
  `GET /providers/:id/models` (202), `POST /providers/:id/test` (202), `POST /analysis/estimate`, `POST /analysis/explain` (202),
  `POST /analysis/compare-models` (202), `GET /analysis`, `GET /analysis/:id`, `POST|GET /investigations/:id/chat`, `GET /usage`.
  Ledger §8 shapes are kept; added fields: Provider `endpoint`, `json_mode`, `revision`, `pricing.price_known`, `limitations`,
  `notes`; estimate `operation`, `mode`, `worst_case_*`, `max_attempts`, `budget`, `approval_request`, `cache`, digests,
  `unavailable_fields`, `available`; Analysis `context_digest`, `failure`, `validation`, `transfer`, `cache_source_id`, `mode`,
  `provider_name`, `locality`; chat POST `message_id`; compare result `comparison_id`, `failed`, `targets`.
- Additional routes beyond the ledger: `GET /providers/:id`, `GET /analysis` (list).
- Job types `ai.explain`, `ai.chat`, `ai.compare`, `ai.models`, `ai.test`.
- Evidence kind written: `ai.interpretation` (`model_interpretation`).
- Migration: version 100 (`ai_core`): `ai_providers`, `ai_analyses`, `ai_cache`, `ai_calls`, `ai_chat_messages`,
  `ai_approval_uses`. FKs only to foundation `analyses`/`investigations`.

## Tests

From the worktree root:

- `python -m unittest discover -s tests/ai -t .` -> `Ran 46 tests … OK`
- `python -m unittest discover -s tests -t . -v` -> `Ran 170 tests … OK` (124 foundation/legacy + 46 AI)

Acceptance coverage (FakeTransport mock provider, FakeResolver, fake DPAPI protector): valid result; invalid JSON
(retry once, then fail) and schema-invalid (no retry); invented evidence IDs (whole reject and partial); prompt-injection
strings in command line/title stay inside the escaped data block with no effect on validation, approvals, rules or
severity; timeout (no retry, no fallback); partial and truncated results; unknown price (null cost, cost cap refused);
secret-bearing command line and profile path redacted in the cloud payload; cloud without approval refused with zero
transport calls; approvals for a different model, budget, mode or payload refused (approval stays unused) and a
fresh approval works; local works with outbound disabled while cloud fails with `feature_unavailable` (endpoint and,
if toggled after approval, in the job); no local->cloud fallback on connection refusal or HTTP 500; cache hit for an
identical context, miss after new evidence, new runtime identity or another model; no rule audit, no approvals, no
legacy bridge calls, no imports of other feature packages; baseline severity and the snapshot evidence unchanged;
API key never returned, audited or stored in plaintext in the DB files; `deep.*`/code-like data never sent.

## Integration steps for the lead

1. Merge `agent/02-ai`.
2. Append to `DEFAULT_PACKAGES` in `sentinel/app.py`: `"sentinel.ai",` (range 100–199 is already in `PACKAGE_RANGES`).
3. No server.py changes are needed. Routes do not collide with Agent 3 (`/analysis/research`, `/analysis/research/:id`)
   or Agent 4 (`/analysis/static`): those are POST or longer paths; note `GET /analysis/:id` would match
   `GET /analysis/research` or `GET /analysis/static` if anyone added those exact GET routes (none are in the ledger).
4. Frontend (Agent 8): follow docs/api/ai.md §5 "Cloud approval flow"; render all model text as plain text; show
   `transfer_preview.preview_text` and `fields_redacted` before issuing an approval; show `rule_severity` from the
   investigation separately from the AI verdict.

## Unresolved questions

- Should `GET /analysis/:id` also serve non-AI analyses (static/deep)? It currently returns 404 for non-`ai.*` kinds.
- Ledger §8 lists `budget:{max_cost?, max_tokens?}` per request; for compare, the budget applies to each target
  independently (documented). Confirm that is the intended semantics.
- AI jobs use the light pool; if intel jobs need guaranteed light capacity, the lead may want a dedicated pool.

## Security implications

- Cloud transfer requires outbound enabled + stored key + a consumed approval matching the exact redacted payload,
  destination (provider|model|endpoint) and budget caps; job-side verification refuses any drift; one approval per job.
- Redaction relies on `ctx.redactor` (profile paths, configured user/computer names, CLI secrets, emails, SIDs,
  private IPs). Non-profile paths (e.g. `C:\Fixtures\…`) are not considered private and are sent; free-form secrets the
  redactor does not recognise would be sent too. The transfer preview shows exactly what leaves.
- Evidence-ID citation and proposal checks prevent fabricated references; proposals are inert data.
- Model output is sanitised (control/bidi/zero-width) but still untrusted; render as text only.
- Provider error bodies are never stored or surfaced (only HTTP status), so prompt echoes or keys in error pages cannot leak.
- `ai_calls` stores only counts, statuses and durations.

## Not implemented

- Native (non-OpenAI-compatible) providers: reported as `ai.native_providers` unavailable.
- Binary/decompiled code transfer: never implemented; `ai.binary_transfer` stays disabled and reported unavailable.
- Streaming responses and task routing (per-task default provider) are not implemented; the client picks the provider per request.
- Install-date estimate is only available from sigcheck's file date; no other source exists in the evidence.
