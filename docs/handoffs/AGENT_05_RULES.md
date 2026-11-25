# Agent 5 handoff — rule proposals, exclusions and rollback

Branch `agent/05-rules`, worktree `C:/Users/user/sentinel-wt/a05`, base = Wave 1 freeze commit `53b9587`.
Interface doc: `docs/api/rules.md`.

## Scope completed

- **Rule catalog adapter** (`sentinel/rules/catalog.py`): stable IDs for every deterministic legacy rule —
  `assess_proc` (10), `assess_conn` (4), `judge_vt` (5), `staging_grade` (3), `hollows_table` (9), msert line matching (1)
  and every `RULES` text entry (45, content-derived IDs). Mapper from any legacy flag (`(sev, why)` tuple/list or module
  flag dict + module id) to its rule ID; dynamic `why` strings matched by template + severity; text flags replay
  `flag_text`'s rule choice. Rule revision = digest(legacy rule source + adapter version + active exception set).
  `GET /rules`, `GET /rules/:id`. Legacy detection is untouched.
- **Typed proposals** (`validation.py`, `service.py`): `rule_exception` and `severity_adjustment` (lower only, baseline
  kept). Required scope = exact SHA-256 + existing exceptable rule ID; optional exact path / verified signer only narrow.
  Rejects wildcards/globs/regex, directory/name/publisher scopes, suppress-all, scanner/module/family disabling,
  non-exceptable rules, unverified identities, expiry > 90 days, executable content (code keys, script/markup/command
  values), control/bidi characters, oversized fields. Identity verification: a registered artifact that re-hashes to the
  SHA-256 now, or a current item flagged by that rule whose file hashes to it now. Detection-predicate proposals are
  stored `unsupported` with an explanation and can only be rejected. Model proposals (`source.kind: "model"`) are data.
- **Dry-run preview**: current findings (live snapshot + `module_raw` of every table module, exclusions via
  `module_detail`) and historical `observation.*` evidence; counts (`match`, `already_excluded`, `unverifiable`,
  `no_match`), examples, semantics before/after, limitations; stored 15 min with the rule revision.
- **Hashing**: `HashCache` (LRU 4096 entries, key (normcase path, size, mtime_ns), streamed SHA-256, ≤ 512 MiB, lexical
  `check_path` rules so UNC/device paths are never touched, links refused, never executes anything).
- **Accept / reject / rollback / expiry**: binders for `rules.accept` (proposal id + revision, preview id + digest, current
  rule revision; preview expiry) and `rules.rollback` (exception, proposal revision, preview id, rule revision);
  transactional apply (exception row, journal event, audit, `rules.decision` evidence when linked to an investigation);
  default 30-day expiry; engine enforces `expires_at` itself; expiry/rollback are final (re-allowing requires a new
  proposal + preview + approval). Hash change re-enables the rule automatically (match requires the current hash).
- **Rule-event journal** (`rule_events`, append-only triggers): `proposed, unsupported, previewed, accepted, rejected,
  expired, rolled_back`; `GET /rules/events` and `sentinel.rules.list_events(ctx, ...)` for Agent 9.
- **server.py hooks** (`sentinel/rules/hooks.py`): `apply_live`, `apply_module`, `active_flags`, `engine_for` — pure
  (inputs never mutated; changed items are shallow copies), identity with zero exceptions, legacy exclusions take
  precedence, suppressed flags kept in `suppressedFlags`, `baselineLevel` kept.

## Files

All new: `sentinel/rules/{__init__,catalog,engine,hashing,hooks,migrations,routes,service,validation}.py`,
`tests/rules/{__init__,test_catalog,test_hooks,test_proposals}.py`, `docs/api/rules.md`, this file.
No edits to foundation, `sentinel/app.py`, `tests/support/**` or `server.py`.

## Public interfaces & migrations

- Migration `400 rules_core`: tables `rule_proposals`, `rule_previews`, `rule_exceptions`, `rule_events` (+ triggers
  forbidding UPDATE/DELETE on `rule_events`). FKs only to foundation `investigations`.
- Routes: `GET /rules`, `GET /rules/events`, `GET /rules/:id`, `POST /rules/:id/rollback`, `GET|POST /rule-proposals`,
  `GET /rule-proposals/:id`, `POST /rule-proposals/:id/{preview,accept,reject}`, `GET /rule-exceptions`,
  `GET /rule-exceptions/:id`. Ledger §8 shapes kept; fields only added. `GET /rule-proposals` filters: `?status=`,
  `?investigation_id=`.
- Approval targets (confirmed with Agent 8's assumption): `rules.accept` target `{"proposal_id"}`, params
  `{"preview_id"}`; `rules.rollback` target `{"exception_id"}`, params `{}`.
- Python: `sentinel.rules.list_events`, `sentinel.rules.current_revision`, `ctx.services["rules"]` (`RulesService`),
  `sentinel.rules.hooks.*`, `sentinel.rules.catalog.RuleCatalog`.
- Feature flags: `rules.catalog`, `rules.proposals`, `rules.detection_predicates` (unavailable),
  `rules.enforcement` (available once a hook call is observed).

## Tests run

`python -m unittest discover -s tests -t . -v` from the worktree root: **164 tests, OK** (40 new in `tests/rules`:
7 catalog parity, 17 hooks, 16 HTTP lifecycle/validation; 124 pre-existing foundation + legacy tests still green).
Rules only: `python -m unittest tests.rules.test_catalog tests.rules.test_hooks tests.rules.test_proposals` → 40 OK.
Covered: parity (every flag from the real `assess_proc`, `assess_conn`, `judge_vt`, `staging_grade`, `hollows_table`,
`flag_text`, msert maps to a cataloged rule of the same severity; all function rules exercised); hooks are identity with
no engine / no exceptions; ~47 hostile or broad model proposals rejected with specific codes and nothing stored; hash-
exact exception suppresses only the intended rule on the intended hash (unrelated rules, other hashes, connections
untouched); changed/missing file re-enables; stale preview, foreign preview, changed rule revision, replayed and
wrong-action approvals blocked (approval left unconsumed on 409); expiry and rollback restore behavior and revision;
original findings and `RES` unchanged; legacy exclusions win; decision evidence + journal + audit written.

## Integration steps for the lead

1. `sentinel/app.py`: append `"sentinel.rules"` to `DEFAULT_PACKAGES`, e.g.
   `DEFAULT_PACKAGES = (…existing…, "sentinel.rules")`.
2. `server.py`: apply the four edits in `docs/api/rules.md` §6 (import block with identity fallbacks; `apply_live`
   before `LIVE.update` in `live_loop`; `active_flags` + `excludedCount` in `module_summary`; `apply_module` on the
   `module_detail` return). Then `rules.enforcement` turns available after the first live loop.
3. Frontend (Agent 8): render `suppressedFlags` / `adjustedFlags` / `baselineLevel` / `baselineSev` like `excludedFlags`;
   fixtures in `docs/api/rules.md`.

## Unresolved questions

- Ledger §8 lists the rollback approval binding as "proposal revision + preview id + rule revision"; implemented as that
  plus the exception id. Fine unless the lead wants it narrower.
- Ledger §7 could note that `rules.accept`/`rules.rollback` approvals are 409 (not `approval_invalid`) when the binder
  finds a stale preview / changed revision, because binders run before the consume UPDATE (foundation behavior).

## Security implications

- Exceptions never disable scanners or modules, never cover text/msert/command-line/LOLBin/memory-tampering rules, and
  require an exact, currently verified SHA-256; any byte change re-enables the rule.
- Proposal content is inert data: no evaluation, no regex compilation of user/model input, no paths executed; hashing
  only reads local drive-letter files (no UNC → no SMB/network side effects, links refused).
- Only the approvals route issues approvals; model/job code cannot. Every mutation is audited, journaled and (when
  linked) evidenced. Rationale text is stored as plain text; the UI must render it as text.
- Hashing on the live loop thread is bounded (cache, size cap) but a first-time hash of a large executable delays one
  loop iteration.

## Not implemented

- New/refined detection predicates: reported `unsupported` (`rules.detection_predicates` unavailable) — the legacy engine
  has no data-driven predicate language.
- Exceptions for text-module and msert findings (no file identity); legacy finding exclusions remain the mechanism.
- Background expiry: expiry is enforced at match time by the engine and recorded on the next rules API call; no new
  timer/thread was added.
