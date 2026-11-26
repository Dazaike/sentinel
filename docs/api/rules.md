# Sentinel v1 rules package (Agent 5) — `sentinel.rules`

Rule catalog adapter, typed proposals, dry-run previews, hash-scoped exceptions, expiry, rollback and the rule-event
journal. Legacy detection in `server.py` (`assess_proc`, `assess_conn`, `RULES`/`flag_text`, `judge_vt`,
`staging_grade`, `hollows_table`, msert line matching) stays authoritative and is never modified or re-run: the package
only re-labels flags that an approved, unexpired, hash-verified exception covers, and only once the lead has wired the
hooks in §6 into `server.py`.

Package entry: `sentinel.rules` (`MIGRATIONS` = version 400 `rules_core`, `init`, `register`, `features`). Python 3.10
stdlib only. All examples below are **sanitized fixture data** produced by the test fixtures in `tests/rules/`
(`C:\Fixtures\a.exe` = synthetic file whose bytes are `MZ fixture A`).

## 1. Rule catalog and IDs

Every legacy rule has a stable ID. Function rules are fixed in `sentinel/rules/catalog.py` (`FUNCTION_RULES`); dynamic
`why` strings are matched by template **and** severity (`"Signature {status}"` is `proc.signature_tampered` at `high`
and `proc.signature_other` at `low`). Text rules get `text.<slug of why>.<6 hex of sha256(section_re, line_re, sev, why)>`,
so an unchanged rule keeps its ID and a changed rule gets a new one.

| Family | Source | Scope | IDs |
|---|---|---|---|
| `proc` | `assess_proc` | `live_process` | `proc.system_name_path`*, `proc.explorer_path`*, `proc.signature_tampered`*, `proc.signature_other`, `proc.unsigned`, `proc.staging_folder`, `proc.encoded_command`*, `proc.script_launcher`*, `proc.unsigned_internet`, `proc.internet` |
| `conn` | `assess_conn` | `live_connection` | `conn.unsigned_listen_all`, `conn.unsigned_internet`, `conn.uncommon_port`, `conn.plain_http` |
| `vt` | `judge_vt` | `module_table` (autoruns) | `vt.detected`*, `vt.low_count`, `vt.unknown`, `vt.unsigned`, `vt.missing_file`* |
| `sig` | `staging_grade` | `module_table` (sigcheck) | `sig.runtime_extracted`, `sig.staging_unsigned`, `sig.unsigned` |
| `mem` | `hollows_table` | `module_table` (memory) | `mem.implanted_pe`*, `mem.hollowed_module`*, `mem.replaced_jit`, `mem.hook_trampolines`, `mem.jit_memory`, `mem.small_exec_pages`, `mem.shellcode`*, `mem.pe_header`*, `mem.hooks_only` |
| `msert` | `run_module` | `module_text` (msert_quick/full) | `msert.detection`* |
| `text` | `RULES` via `flag_text` | `module_text` (persistence, tasks, network, artifacts) | 45 IDs, one per `RULES` entry* |

`*` = not exceptable (`exceptable: false` with `not_exceptable_reason`; proposals get `rule_not_exceptable`, neither a
`rule_exception` nor a `severity_adjustment` is accepted): text-module and msert findings have no file identity;
command-line / launcher-name rules would turn a hash exception into a blanket allow of a system binary;
memory-tampering rules describe runtime memory, not the file.

High-severity identity rules are not exceptable either (decision, adapter `/2`, answering the QA report's policy note):
`proc.system_name_path` and `proc.explorer_path` (a system binary name outside its system location is the masquerade
the rule exists to catch; no legitimate file needs it), `proc.signature_tampered` (HashMismatch/NotTrusted/Incompatible:
the file is not what its signer shipped; replace or re-sign it) and `vt.detected` (three or more AV engines detect the
exact file; a knowingly kept tool can still get a legacy exclusion, which stays visible as an exclusion). The lower
tiers (`proc.signature_other`, `vt.low_count`, ...) stay exceptable. Exceptions on these four rules accepted before
adapter `/2` keep applying until they expire (≤ 90 days) or are rolled back; open previews go stale because the rule
revision includes the adapter version, and accept re-checks `exceptable` (409 `unknown_rule`).

Mapping a legacy flag: `RuleCatalog.map_flag(scope, flag, module=None)` with `scope` in `live_process`,
`live_connection`, `module`; `flag` is `(sev, why)` / `[sev, why]` or a module flag dict `{sev, why, section, text}`.
Text flags replay `flag_text`'s choice (first rule with the highest severity whose section and line regexes match the
stored line) to tell apart rules that share a `why` (e.g. the two "Tampered signature" rules).

**Rule revision** = `sha256(canonical JSON of {adapter: "sentinel.rules.adapter/2", source: digest(RULES list, SEV, sha256 of
each bridged legacy function's source), exceptions: [[id, rule_id, type, sha256, path, signer, new_severity, expires_at]
for every active unexpired exception]})`. It changes when legacy rule code changes, and on every accept, rollback and expiry.

## 2. Routes (all under `/api/v1`, foundation auth/Origin/body rules apply)

| Method & path | Body | Response |
|---|---|---|
| `GET /rules` | | `{schema_version, revision, adapter_version, source_digest, items:[Rule], limitations, generated_at}` |
| `GET /rules/:id` | | `Rule` + `{revision, exceptions:[Exception (active)]}`; 404 unknown |
| `GET /rules/events?after=&limit=&type=` | | `{items:[Event], page, after, next_after, revision}` (`limit` 1-500, default 200; `type` in `proposed, unsupported, previewed, accepted, rejected, expired, rolled_back`) |
| `POST /rules/:id/rollback` | `{approval_id}` | `{exception}`; `:id` = exception id |
| `GET /rule-proposals?status=&investigation_id=&limit=&offset=` | | list of Proposal record |
| `POST /rule-proposals` | `{proposal, source?:{kind:"user"\|"model", analysis_id?}, investigation_id?}` (max 32 KiB) | 201 Proposal record; 422 `validation_failed` with `details.errors[{path, code, message}]` |
| `GET /rule-proposals/:id` | | Proposal record |
| `POST /rule-proposals/:id/preview` | `{}` | `{preview}` |
| `POST /rule-proposals/:id/accept` | `{approval_id, preview_id}` | `{proposal, exception}` |
| `POST /rule-proposals/:id/reject` | `{reason?}` (≤ 500 chars; markup/script content → 422 `executable_content`, control characters → 422 `invalid_characters`; stored, journaled and served **redacted**) | Proposal record |
| `GET /rule-exceptions?status=&rule_id=&limit=&offset=` | | list of Exception (`status` in `active, expired, rolled_back`) |
| `GET /rule-exceptions/:id` | | Exception |

Errors: 404 `not_found`; 409 `conflict` with `details.reason` in `not_open` (proposal not pending/previewed),
`proposal_expired`, `stale_preview` (missing, foreign, expired or outdated preview), `rule_revision_changed`,
`duplicate_exception`, `not_active` (rollback), `unknown_rule`; 403 `approval_required` (no `approval_id`), 403
`approval_invalid` (`details.reason` from the foundation: `consumed`, `expired`, `wrong_action`, `changed`, ...).

### Approvals (`POST /api/v1/approvals`, `confirm: true`)

| action | `target` | `params` | Bound to (`target_digest`) | scope | TTL |
|---|---|---|---|---|---|
| `rules.accept` | `{"proposal_id": "rprop_…"}` | `{"preview_id": "rpv_…"}` | proposal id + revision, preview id + digest, current rule revision | `rules.proposal:<id>` | 300 s |
| `rules.rollback` | `{"exception_id": "rexc_…"}` | `{}` | exception id, proposal id + revision, preview id, current rule revision | `rules.exception:<id>` | 300 s |

The binder recomputes everything from current state at issue and again at consume: a preview older than 15 minutes,
a preview of another proposal, any rule-revision change (another accept, rollback, expiry, legacy rule code change), a
decided/expired proposal or a duplicate active exception → 409 before anything is consumed. A reused approval is
blocked (409 because the proposal is no longer open, or 403 `approval_invalid`/`consumed`). Model output and job code
can never issue or consume approvals; `source.kind: "model"` proposals are inert data until a user previews and approves.

### Proposal (ledger §8)

```json
{"type": "rule_exception" | "severity_adjustment", "rule_id": "proc.unsigned",
 "match": {"sha256": "<64 hex, required>", "path": "<exact absolute file path, optional>", "signer": "<exact verified signer, optional>"},
 "new_severity": "low" /* severity_adjustment only; must be lower than the rule's severity */,
 "expires_in_days": 30 /* 1-90, default 30 */, "rationale": "<= 2000 chars", "evidence_refs": ["ev_…"]}
```

Validation (all → 422, nothing stored, audited as `rules.proposal.invalid` with error codes only):

| code | when |
|---|---|
| `missing_hash`, `invalid_hash` | no/invalid SHA-256, empty-file or all-zero hash |
| `wildcard` | `* ? %` in hash/path/signer/rule_id, regex metacharacters in rule_id, `glob/pattern/regex/...` keys |
| `broad_scope` | `directory/name/publisher/vendor/process/module/...` keys, directory paths (trailing `\`) |
| `suppress_all` | rule_id `*`, `all`, `any`, ... |
| `scanner_disable` | rule_id naming a scanner/module (`autoruns`, `module.memory`, `mem.all`, ...) |
| `unknown_rule`, `invalid_rule_id`, `missing_rule` | rule not in `GET /rules` |
| `rule_not_exceptable` | rule marked not exceptable (message = reason) |
| `unverified_identity` | no registered artifact re-hashing to the SHA-256 (and exact path), and no current item flagged by this rule whose file hashes to it now (and satisfies path/signer) |
| `duplicate_exception` | an active exception for the same rule + hash exists |
| `executable_content` | keys like `code/script/command/eval/lambda/...`, or values with script/markup/command content: any `<` or `>`, event-handler attributes (`on<name>=`), `href=`, `javascript:`/`vbscript:`/`data:text/html`, `__import__`, `eval(`, `powershell -…`, `cmd /c`, `$(`, ... The only `<…>` accepted are Sentinel's own redaction placeholders, exactly as written (`<user>`, `<computer>`, `<email>`, `<sid>`, `<private-ip>`, `<redacted>`), so a model rationale quoting its redacted context passes; they are blanked before the scan, so they cannot join surrounding text into markup (`<<user>b>` is still rejected) |
| `invalid_characters` | control or bidi-override characters |
| `too_long`, `too_large`, `too_deep`, `too_many` | rationale > 2000, path > 520, signer > 200, proposal > 16 KiB, depth > 4, > 50 evidence refs |
| `severity_not_lower`, `invalid_severity`, `missing_severity`, `unexpected_field` | severity rules |
| `expiry_too_long`, `invalid_expiry`, `invalid_type` | `expires_in_days` outside 1–90 or not an integer |
| `unknown_type`, `missing_type`, `unknown_field`, `unsupported_predicate` | schema |
| `invalid_evidence_ref`, `unknown_evidence`, `unknown_analysis`, `unknown_investigation`, `invalid_source` | references |
| `evidence_investigation_mismatch` | `investigation_id` given and an `evidence_refs` entry belongs to a different investigation (evidence with no investigation is allowed) |

`type` in `detection_predicate, new_rule, refine_rule, rule_predicate, new_detection, refined_detection, detection_rule`
(and no executable content) → stored with `status: "unsupported"`, `validation.ok: false`, code `unsupported`: the
legacy engine has no data-driven predicate language, so a new/refined detection can never be applied. It can only be
rejected.

The proposal is linked to an investigation if `investigation_id` is given (every investigation-scoped ref must then belong
to it) or all investigation-scoped `evidence_refs` belong to one; refs spanning several investigations link none.
`rationale` is run through the foundation redactor before it is stored (secrets, user names, emails, private IPs).
Pending proposals expire after 7 days.

### Proposal record

```json
{"schema_version": 1, "id": "rprop_01a21508fc465b581ae4c3bdab09",
 "revision": "00bc25f8146cf5580eb5f557153f3bb37bc182063040c8dc2ac8898110cf7942", "status": "pending", "type": "rule_exception",
 "proposal": {"type": "rule_exception", "rule_id": "proc.unsigned",
              "match": {"sha256": "8d92d43fba911ecec3fe0210bb7b1a3db1ae3b482f62db529298aa8012907217"},
              "expires_in_days": 30, "rationale": "Internal build tool; unsigned by design.",
              "evidence_refs": ["ev_01a21508fc423845a405c4092454"]},
 "source": {"kind": "model", "analysis_id": null},
 "validation": {"ok": true, "errors": []},
 "verification": {"verified": true, "method": "live_process", "label": "a.exe (PID 100)", "at": "2026-01-01T00:00:00.000Z"},
 "rule": {"id": "proc.unsigned", "scope": "live_process", "module": null, "modules": [], "severity": "low",
          "description": "Process executable is not signed.", "source": "assess_proc", "family": "proc",
          "template": "Unsigned binary", "exceptable": true, "not_exceptable_reason": null,
          "identity": "SHA-256 of the process executable at its current path (hashed now)"},
 "baseline_severity": "low",
 "semantics": {"before": "proc.unsigned (low, assess_proc): Process executable is not signed. Flag text \"Unsigned binary\". Fires for every matching item.",
               "after": "Same rule, except where the file's SHA-256 is exactly 8d92d43f…7217: the flag moves to suppressedFlags (still shown, not graded) for 30 day(s) after acceptance. Baseline severity low is kept as baselineLevel.",
               "condition": {"rule_id": "proc.unsigned", "sha256": "8d92d43f…7217", "path": null, "signer": null},
               "effect": "suppress", "baseline_severity": "low", "new_severity": null},
 "investigation_id": "inv_01a21508fc421758c693fd0862ff", "evidence_refs": ["ev_01a21508fc423845a405c4092454"],
 "rule_revision": "5cc53f7fa066a5f7268c899adc7f1d428b294fd1c054e4af9c51181a0bbdcf86", "exception_id": null, "decision": null,
 "created_at": "2026-01-01T00:00:00.000Z", "updated_at": "2026-01-01T00:00:00.000Z", "expires_at": "2026-01-08T00:00:00.000Z",
 "limitations": []}
```

`status`: `pending → previewed → accepted → expired | rolled_back`, or `rejected`, `expired` (pending too long),
`unsupported`. `verification.method`: `artifact`, `live_process`, `live_connection`, `module:<id>`.

Unsupported fixture: `{"status": "unsupported", "type": "detection_predicate", "proposal": {"type": "detection_predicate",
"rationale": "Flag hosts entries for example.test", "evidence_refs": [], "requested": {"condition": {"field": "line",
"contains": "example.test"}}}, "validation": {"ok": false, "errors": [{"path": "$.proposal.type", "code": "unsupported",
"message": "The legacy deterministic engine … can never be applied."}]}, "rule": null, "semantics": null, "limitations":
["This proposal can never be applied: the legacy engine cannot express it safely."], …}`.

Invalid fixture (`{"rule_id": "proc.*", "match": {"sha256": "*", "directory": "C:\\Users\\"}, "script": "x", …}`):

```json
{"error": {"code": "validation_failed", "message": "proposal rejected", "request_id": "req_5d50890c46014077",
  "details": {"errors": [
    {"path": "$.proposal.script", "code": "executable_content", "message": "proposals are data; code, scripts and commands are not accepted"},
    {"path": "$.proposal.rule_id", "code": "wildcard", "message": "rule_id must name exactly one existing rule"},
    {"path": "$.proposal.match.directory", "code": "broad_scope", "message": "directory, name and publisher scopes are not accepted"},
    {"path": "$.proposal.match.sha256", "code": "wildcard", "message": "sha256 must be exact"}]}}}
```

### Preview

Dry run against **current** findings (`ctx.legacy.live_snapshot()`; `module_raw(mid)` for every table module, with
`module_detail(mid)` telling which rows a legacy exclusion hides) and **historical** findings (`observation.process`,
`observation.connection`, `observation.finding` evidence, up to 2000 rows per kind). Each flagged item gets one of
`match`, `already_excluded` (would match but a user exclusion wins), `unverifiable` (no hashable file now), `no_match`.
At most 2000 identity checks per phase; previews expire after 15 minutes.

```json
{"preview": {"schema_version": 1, "id": "rpv_01a21508fc4f7092f197f682daf6", "proposal_id": "rprop_01a21508fc465b581ae4c3bdab09",
  "proposal_revision": "00bc25f8…7942", "rule_revision": "5cc53f7f…cf86",
  "affected": {"current": 1, "historical": 1,
    "examples": [
      {"phase": "current", "source": "live_process", "label": "a.exe (PID 100)", "rule_id": "proc.unsigned",
       "flag": {"sev": "low", "why": "Unsigned binary"}, "status": "match", "path": "C:\\Fixtures\\a.exe",
       "ref": {"pid": 100, "start": "2026-01-01T00:00:00.0000000+00:00"}, "effect": "suppressed"},
      {"phase": "current", "source": "live_process", "label": "a.exe (PID 300)", "rule_id": "proc.unsigned",
       "flag": {"sev": "low", "why": "Unsigned binary"}, "status": "already_excluded", "path": "C:\\Fixtures\\a.exe",
       "ref": {"pid": 300, "start": "2026-01-01T00:00:01.0000000+00:00"}, "effect": "none (legacy exclusion takes precedence)"},
      {"phase": "historical", "source": "evidence:process", "label": "a.exe (PID 100)", "rule_id": "proc.unsigned",
       "flag": {"sev": "low", "why": "Unsigned binary"}, "status": "match", "path": "C:\\Fixtures\\a.exe",
       "ref": {"evidence_id": "ev_01a21508fc423845a405c4092454", "investigation_id": "inv_01a21508fc421758c693fd0862ff",
               "observed_at": "2026-01-01T00:00:00.000Z"}, "effect": "suppressed"}],
    "already_excluded": {"current": 1, "historical": 0}, "unverifiable": {"current": 0, "historical": 0},
    "not_matching": {"current": 1, "historical": 0}, "unverifiable_examples": []},
  "semantics": {"before": "…", "after": "…", "condition": {…}, "effect": "suppress", "baseline_severity": "low", "new_severity": null},
  "limitations": [
    "Live processes and connections match through the executable's SHA-256 computed now; items without a hashable path cannot match.",
    "Connections are matched through their owning process's executable.",
    "Scan module rows match on the scanner-recorded SHA-256 (autoruns, sigcheck) and the file's current hash; memory rows on the image path's current hash.",
    "Text-module findings carry no file identity and are never affected.",
    "Historical evidence did not record file bytes: historical matches hash the recorded path now, so a file changed or deleted since then is reported as unverifiable rather than assumed.",
    "This is not a prediction of future impact: any file with this exact SHA-256 will be affected wherever this rule fires until the exception expires or is rolled back.",
    "Historical connection evidence records no owner executable path, so historical connections are unverifiable."],
  "created_at": "2026-01-01T00:00:00.000Z", "expires_at": "2026-01-01T00:15:00.000Z"}}
```

For `severity_adjustment` the example `effect` is `severity_lowered:<baseline>-><new>`.

### Accept / Exception

`accept` consumes the approval, then in one write transaction re-checks proposal + preview + rule revision, marks the
proposal `accepted`, inserts the exception (expires `now + expires_in_days`), appends an `accepted` journal event, an
audit record (`rules.exception.accept`) and, when linked, a `rules.decision` evidence row (`trust_class:
user_assertion`; expiry uses `machine_observation`). Then the in-memory engine is reloaded.

```json
{"schema_version": 1, "id": "rexc_01a21508fc54d23548bfc7df18fb", "status": "active", "effective": true, "type": "rule_exception",
 "rule_id": "proc.unsigned", "rule": {"id": "proc.unsigned", "severity": "low", "description": "Process executable is not signed.", "scope": "live_process"},
 "match": {"sha256": "8d92d43fba911ecec3fe0210bb7b1a3db1ae3b482f62db529298aa8012907217", "path": null, "signer": null},
 "baseline_severity": "low", "new_severity": null, "proposal_id": "rprop_01a21508fc465b581ae4c3bdab09",
 "proposal_revision": "00bc25f8…7942", "preview_id": "rpv_01a21508fc4f7092f197f682daf6", "approval_id": "apv_01a21508fc51ec94807f456ef1eb",
 "investigation_id": "inv_01a21508fc421758c693fd0862ff", "rule_revision_before": "5cc53f7f…cf86", "rule_revision_after": "18b2efbc…f4fb",
 "created_at": "2026-01-01T00:00:00.000Z", "expires_at": "2026-01-31T00:00:00.000Z", "ended_at": null, "end_reason": null,
 "rollback_approval_id": null,
 "limitations": ["Applies only where the item's file currently hashes to this exact SHA-256; a modified or replaced file re-enables the rule.",
                 "Suppressed flags stay visible as suppressedFlags and the baseline level is kept as baselineLevel.",
                 "Takes effect in legacy grading only once the lead has wired sentinel.rules.hooks into server.py."]}
```

Rollback sets `status: "rolled_back"`, `effective: false`, `ended_at`, `end_reason: "rolled_back"`,
`rollback_approval_id`; the proposal becomes `rolled_back`. Expiry sets `status: "expired"`, `end_reason: "expired"`;
the proposal becomes `expired`. Neither can be undone: re-allowing needs a new proposal, preview and approval, so a
broad or stale behavior is never silently re-enabled. Expiry is enforced by the engine at `expires_at` even before the
next API call records it (records are written lazily by any rules request).

### Events (`GET /rules/events`, also `sentinel.rules.list_events(ctx, after=0, limit=200, types=None)`)

```json
{"items": [
  {"schema_version": 1, "seq": 4, "id": "revt_01a21508fc54124e227a9134db64", "at": "2026-01-01T00:00:00.000Z", "type": "accepted",
   "proposal_id": "rprop_01a21508fc465b581ae4c3bdab09", "exception_id": "rexc_01a21508fc54d23548bfc7df18fb", "rule_id": "proc.unsigned",
   "sha256": "8d92d43f…7217", "rule_revision": "18b2efbc…f4fb", "actor": "user", "request_id": "req_230043956392e5b4",
   "details": {"type": "rule_exception", "preview_id": "rpv_…", "approval_id": "apv_…", "expires_at": "2026-01-31T00:00:00.000Z",
               "rule_revision_before": "5cc53f7f…cf86", "source_kind": "model", "new_severity": null, "baseline_severity": "low"}},
  {"schema_version": 1, "seq": 5, "type": "rolled_back", "exception_id": "rexc_…", "rule_revision": "5cc53f7f…cf86", "details": {"approval_id": "apv_…"}, "…": "…"}],
 "page": {"limit": 200, "offset": 0, "total": null}, "after": 0, "next_after": 5, "revision": "5cc53f7f…cf86"}
```

The journal (`rule_events`) is append-only (SQLite triggers); `rule_revision` is the revision after the event.
`rejected` and `expired` (subject `proposal` or `exception` in `details.subject`) complete the false-positive review trail.

## 3. Python interfaces

- `sentinel.rules.list_events(ctx, *, after=0, limit=200, types=None) -> (items, next_after)` — stable journal reader (Agent 9).
- `sentinel.rules.current_revision(ctx) -> str` — current rule revision.
- `ctx.services["rules"]` = `RulesService`: `catalog()`, `rule_revision()`, `rules_view()`, `create_proposal(body, request_id=)`,
  `preview(id)`, `accept(id, approval_id=, preview_id=)`, `reject(id, reason=)`, `rollback(exception_id, approval_id=)`,
  `list_proposals(...)`, `list_exceptions(...)`, `events(...)`, `sweep()`, `engine` (`ExceptionEngine`), `hasher` (`HashCache`).
- `sentinel.rules.catalog`: `RuleCatalog(source, source_error)`, `.from_bridge(legacy)`, `.map_flag(scope, flag, module=)`,
  `map_function_flag(family, sev, why)`, `FUNCTION_RULES`, `ADAPTER_VERSION`.
- `sentinel.rules.hooks`: `engine_for(app)`, `apply_live(procs, conns, engine)`, `apply_module(mid, result, engine)`,
  `active_flags(mid, flags, table, engine)`.
- AI (Agent 2) submits its `Verdict.proposal` unchanged as `POST /rule-proposals {"proposal": …, "source": {"kind": "model",
  "analysis_id": "an_…"}}`; validation here is authoritative.

## 4. Hook output (what the UI sees once wired)

Live process / connection with a `rule_exception` (fixture, `flags` were `[["low","Unsigned binary"],["med","Runs from a user-writable staging folder"]]`):

```json
{"pid": 100, "name": "a.exe", "path": "C:\\Fixtures\\a.exe", "sig": {"status": "NotSigned", "signer": ""},
 "flags": [["med", "Runs from a user-writable staging folder"]], "level": 2, "baselineLevel": 2,
 "suppressedFlags": [{"sev": "low", "why": "Unsigned binary", "ruleId": "proc.unsigned", "exceptionId": "rexc_01a21508fc54d23548bfc7df18fb"}]}
```

`severity_adjustment`: the flag stays in `flags` with the new severity and `adjustedFlags: [{sev, baselineSev, why, ruleId,
exceptionId}]` is added. Module results (autoruns/sigcheck/memory): the row gets `flags`/`level`/`baselineLevel`/
`suppressedFlags` like a live item; top-level `flags` entries move to `suppressedFlags` (`{...flag, ruleId, exceptionId}`)
or stay with `sev` lowered and `baselineSev`; `counts`/`top` are recomputed and `suppressedCount` added. Legacy
`excluded`/`excludedFlags` are untouched and take precedence. No exceptions → output identical to input.

## 5. Settings, feature flags

No settings keys. Feature flags: `rules.catalog` (unavailable when the legacy rule source is not attached),
`rules.proposals` (available), `rules.detection_predicates` (**unavailable**: new/refined predicates cannot be expressed),
`rules.enforcement` (available only after a hook call has been observed in this run, i.e. the server.py wiring exists).
Actions `rules.accept` / `rules.rollback` get binders (`GET /features` → `actions[].has_binder: true`).

## 6. server.py hooks (lead applies; ledger D8)

1. Imports, after `import hashlib` (top of file):

```python
try:  # sentinel.rules exceptions (ledger D8); legacy grading stays exactly as before if unavailable
    from sentinel.rules.hooks import active_flags, apply_live, apply_module, engine_for
except Exception:  # noqa: BLE001
    def engine_for(app): return None
    def apply_live(procs, conns, engine): return procs, conns
    def apply_module(mid, result, engine): return result
    def active_flags(mid, flags, table, engine): return flags
```

2. `live_loop`, replace the final `with LOCK: LIVE.update(procs=list(procs.values()), conns=conns, ...)` with:

```python
            plist, conns = apply_live(list(procs.values()), conns, engine_for(V1))
            with LOCK:
                LIVE.update(procs=plist, conns=conns, consent=consent, ts=now, error=None)
```

3. `module_summary`, right after `fl = visible_flags(m["id"], r.get("flags"))`:

```python
    excluded = len(r.get("flags") or []) - len(fl)
    fl = active_flags(m["id"], fl, r.get("table"), engine_for(V1))
```
and in the returned dict `"excludedCount": excluded,` (instead of `len(r.get("flags") or []) - len(fl)`).

4. `module_detail`, last line:

```python
    return apply_module(mid, {**module_summary(MOD_BY_ID[mid]), **r}, engine_for(V1))
```

`engine_for(None)` (v1 failed to start) returns None and every hook is the identity. Hooks never raise into the loop:
every error, including engine state access (`mark_hook`, `has_active`), is logged and the input is returned, so a
rules fault never costs a `live_loop` publication or a `module_detail` response. `RES` and stored
`results/<id>.json` are never modified.

## 7. Limitations of legacy matching (explain in the UI)

- No rule IDs exist in server.py; IDs come from this adapter. A legacy code change to a function rule's `why` text or
  severity makes its flags unmapped (no exception applies — fail-safe) until the adapter is updated; the parity tests
  in `tests/rules/test_catalog.py` fail on such a change. The rule revision changes, so open previews/approvals go stale.
- Exceptions need a file identity. Live processes/connections use the executable path reported by WMI; processes with
  no path (protected/system), UNC/device paths, links, unreadable or > 512 MiB files never match. Connections inherit
  their owner process's identity, so a connection exception covers every connection of that executable for that rule.
- File identity is not runtime identity: an exception for `proc.unsigned` on a hash applies to every process running
  those bytes, wherever this rule fires, until expiry or rollback.
- Hashes are computed now (bounded cache; streamed SHA-256; never executes, copies or uploads). A cached hash is reused
  only while the file's size, mtime_ns, file id (`st_ino` + `st_dev`) and NTFS change time (`ChangeTime`, read through a
  read-attributes-only handle) are unchanged, and for at most `MAX_AGE` (300 s) before a re-hash. An in-place rewrite
  that restores the mtime still changes the change time, so the rule's flag returns on the next lookup. Remaining limit:
  a writer that also restores the change time (`SetFileInformationByHandle`, needs write-attributes access) keeps the
  old hash for at most `MAX_AGE` plus one background re-hash; files whose change time cannot be read (FAT/exFAT) are
  never cached: module hooks hash them on every lookup and the live loop matches them only while they fit its inline
  budget. `apply_live` runs on the monitoring thread, so per call it reads at most
  4 MiB / 32 files inline (`LIVE_INLINE_BYTES`, `LIVE_INLINE_FILES` in `hashing.py`); any other uncached file is queued
  (≤ 256 paths, de-duplicated) for one background worker thread. Until its hash is cached the item does not match and
  keeps its legacy flags; it matches on the first live iteration after the worker finishes (typically the next one, 3 s
  later). An aged-out entry whose identity is unchanged keeps matching while its background re-hash is queued (no flag
  flicker). Module hooks run on request threads and hash synchronously.
- autoruns/sigcheck rows also require the scanner-recorded hash to equal the exception hash; memory rows only have the
  image path. Rows whose `Image Path` is "File not found" cannot match.
- Text-module findings (persistence/tasks/network/artifacts) and msert detections cannot get exceptions; legacy
  per-line finding exclusions remain the tool for those.
- Historical previews hash the recorded path now; they cannot prove what the file was when it was observed.
- `/api/modules` and `/api/module/<id>` reflect exceptions only after steps 3-4 above; investigation snapshots taken
  after wiring store the hooked record (with `suppressedFlags`), earlier snapshots keep the original grading.
