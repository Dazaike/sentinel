# Sentinel v1 history package (Agent 9) — `sentinel.history`

Local history and correlation: an observation recorder fed by server.py hooks, a unified per-investigation timeline,
identity history (first/last seen, versions, hash changes, PID reuse), user-approved known-good baselines and
comparisons, a bounded process/evidence graph, local watchlists, a false-positive review journal, detector health and
coverage, rules/AI replay on saved evidence, safe Markdown/JSON/HTML reports, and visible retention with
approval-gated cleanup.

Package entry: `sentinel.history` (`MIGRATIONS` = version 700 `history_core`, `init`, `register`, `features`).
Python 3.10 stdlib only. **No network, no AI and no subprocess** anywhere in the package, except an AI replay the
user explicitly requests, which goes through the AI package's own gates. All examples are sanitized output of the
test fixtures (`tests/history/`; `C:\Fixtures\…`, `203.0.113.0/24`, `*.example.test`); IDs are shortened where marked `…`.

## 1. Concepts

| Concept | Rule |
|---|---|
| Runtime identity | PID + creation time (`proc:<pid>:<start>`, same string as foundation `process_identity`). A PID with another creation time is **another process**; it is never merged and appears only as a `pid_reuse` warning. Without a creation time the key is `procx:<pid>:<hash(name,path)>` with `identity_quality: "pid_only"`, and nothing is marked `same_identity`. |
| File identity | Path (case-insensitive key) + SHA-256 **only when already measured** (scanner-recorded autoruns/sigcheck hash or a registered artifact). The recorder never reads or hashes files. File identity is not runtime identity. |
| Timestamps | Every `at` is UTC `YYYY-MM-DDTHH:MM:SS.mmmZ`. Legacy module times are naive local time and are converted (`assumed_local_time`). `at_quality`: `observed` (the source says when it happened: process creation, rule event, review), `collected` (when a collector captured it), `estimated` (derived: process end between two snapshots, snapshot without a collection time), `missing` (no time; listed after timed items). |
| Correlation | `relation`: `same_identity` (same PID + creation time, owned connection, same scan item), `temporal` (only within `window_s`, default 120 s, of the subject), `null` (attached evidence, attribute matches such as same path/hash, PID-reuse warnings). Every item has `correlation.basis`; correlation is never presented as causation. |
| Dedup | Conservative: merged only when kind, source, content digest, timestamp and identity are all equal; merged refs are kept in `duplicates`. |
| Gaps | Holes > 30 s in recorded live coverage between the first timeline item and the later of the last item / the identity's last_seen; "no live observations were recorded" when the hook never ran. |
| Trust | Baselines, reviews and watchlists never trust, allowlist, exclude or re-grade anything. Rule severity stays with the deterministic rules. |

## 2. Routes (all under `/api/v1`; foundation auth/Origin/body rules apply)

| Method & path | Body / query | Response |
|---|---|---|
| `GET /investigations/:id/timeline` | `?offset&limit` (≤200) `&window_s` (0–86400, default 120) | `{schema_version, investigation_id, identity, items:[TimelineItem], gaps:[{from,to,reason}], page, limitations}` |
| `GET /investigations/:id/history` | | `{identity, first_seen, last_seen, recorded, ended_at?, file, versions, hash_changes, pid_reuse, rule_events, fp_reviews, replays, watch_hits, limitations}` |
| `GET /investigations/:id/graph` | `?depth` (1–4, default 2) `&limit` (1–500 nodes, default 100) | `{root, depth, limit, nodes:[{id,type,label,props}], edges:[{id,from,to,type,provenance,observed_at,certainty,props?}], truncated, limitations}` |
| `GET /baselines` | `?status=draft\|approved\|superseded&limit&offset` | list of Baseline |
| `POST /baselines` | `{name, scope?:[executables\|services\|scheduled_tasks\|autoruns\|signatures\|network], window_days? (1–365, default 7), notes?}` | 201 Baseline (`status: "draft"`) |
| `GET /baselines/:id` | | Baseline |
| `GET /baselines/:id/items` | `?limit&offset` | list of BaselineItem `{key, scope, label, attrs}` |
| `POST /baselines/:id/approve` | `{approval_id}` | Baseline (`status: "approved"`); 403 `approval_required` (with `details.approval_request`) / `approval_invalid`; 409 if not a draft |
| `POST /baselines/:id/compare` | `{window_days?, investigation_id?}` | Comparison `{added, removed, changed, not_rechecked, stale_exclusions, counts, sources, truncated, limitations, evidence_id?}` |
| `POST /investigations/:id/replay` | `{mode:"rules"}` or `{mode:"ai", provider_id, model?, ai_mode?, reasoning?, budget?, approval_id?}` | 202 `{job, estimate, replay}` |
| `GET /replays/:id` | | Replay (AI replays are finalized lazily when read after their job ends) |
| `POST /investigations/:id/export` | `{format:"md"\|"json"\|"html", include_raw?:false, approval_id?}` | 200 `{id, filename, media_type, content, size, sha256, include_raw, redacted, created_at, limitations}` |
| `GET /watchlists` | `?include_deleted=true&limit&offset` | list of Watchlist |
| `POST /watchlists` | `{name, kind: sha256\|path\|name\|ip\|host\|port\|signer, value, note?}` | 201 Watchlist + `retroactive_hits` |
| `POST /watchlists/:id/delete` | `{}` | Watchlist (`status: "deleted"`; hits are kept) |
| `GET /watchlists/hits` | `?after=<seq>&watchlist_id&limit&offset` | list of Hit (newest first) + `next_after` |
| `GET /detectors/health` | | `{detectors:[…], hooks:{live, module}, limitations}` |
| `GET /fp-reviews` | `?investigation_id&rule_id&decision&limit&offset` | list of Review (newest first) |
| `POST /fp-reviews` | `{investigation_id?, decision, subject?, rule_id?, note?, evidence_refs?, supersedes?}` | 201 Review |
| `GET /storage` | | `{database, disk, tables, retention, cleanup, limitations}` |
| `POST /storage/cleanup` | `{approval_id, before?: "YYYY-MM-DD"}` | `{cutoff, deleted:{table:n}, total, completed_at}`; 403 without approval |

Errors: 404 `not_found` (unknown investigation/baseline/replay/watchlist), 422 `validation_failed` (schema, bad
query parameters, wildcard watchlist values, unknown evidence refs), 409 `conflict` (`details.reason`: `not_draft`,
`duplicate`, `deleted`, `content_mismatch`), 403 `approval_required` / `approval_invalid` (foundation reasons),
503 `feature_unavailable` (rules replay without legacy rule functions, AI replay without the AI package).

### Approvals (`POST /api/v1/approvals`, `confirm: true`)

| action | `target` | `params` | Bound to (`target_digest`) | scope | TTL |
|---|---|---|---|---|---|
| `history.baseline_approve` | `{"baseline_id": "hbl_…"}` | `{}` | baseline id + content digest (draft only; content re-verified) | `history.baseline:<id>` | 300 s |
| `history.export_raw` | `{"investigation_id": "inv_…"}` | `{"format": "md"\|"json"\|"html"}` | investigation id + evidence bundle digest + format | `investigation:<id>` | 300 s |
| `history.storage_cleanup` | `{"scope": "history"}` | `{"before"?: "YYYY-MM-DD"}` (default: today − `history.retention_days`) | cutoff + exact per-table row counts that would be deleted | `history.storage` | 300 s |

New evidence after a raw-export approval, other row counts before cleanup, or another baseline → `approval_invalid`
(`changed`). Approvals are single use (`consumed`). The preview shows what will happen (item counts, kinds, rows).
`history.storage_cleanup` accepts only the exact target `{"scope": "history"}`; any other target → 422 at issue.

## 3. UI contract examples (fixture output)

### TimelineItem list (`GET /investigations/inv_…/timeline?limit=50`)

```json
{"schema_version": 1, "investigation_id": "inv_01a2152f4aa4…",
 "identity": {"type": "process", "key": "proc:4242:2026-01-01T00:00:00.0000000+00:00", "quality": "pid_created",
              "pid": 4242, "created": "2026-01-01T00:00:00.0000000+00:00", "created_utc": "2026-01-01T00:00:00.000Z"},
 "items": [
  {"id": "tl_ev_ev_01a2152f4aa5…", "at": "2026-01-01T00:00:00.000Z", "at_quality": "collected", "kind": "observation.process",
   "source": "sentinel.live", "summary": "Snapshot: sample.exe (PID 4242), rule severity low", "evidence_ref": "ev_01a2152f4aa5…",
   "history_ref": null, "process": {"pid": 4242, "created": "2026-01-01T00:00:00.0000000+00:00"}, "relation": "same_identity",
   "correlation": {"basis": "same_identity"}, "trust_class": "machine_observation", "duplicates": [], "superseded_by": null},
  {"id": "tl_created_proc:4242:…", "at": "2026-01-01T00:00:00.000Z", "at_quality": "observed", "kind": "process.created",
   "source": "sentinel.live (process creation time reported by Windows)", "summary": "sample.exe (PID 4242) created",
   "evidence_ref": null, "history_ref": null, "process": {"pid": 4242, "created": "…"}, "relation": "same_identity",
   "correlation": {"basis": "same_identity"}, "trust_class": "machine_observation", "duplicates": []},
  {"id": "tl_h_hev_01a2152f4a8f…", "at": "2026-01-01T00:00:03.000Z", "at_quality": "collected", "kind": "process.first_seen",
   "source": "sentinel.live", "summary": "old.exe (PID 4242) first observed", "evidence_ref": null, "history_ref": "hev_01a2152f4a8f…",
   "process": {"pid": 4242, "created": "2025-12-31T22:00:00.0000000+00:00"}, "relation": null,
   "correlation": {"basis": "pid_reuse_different_process",
                   "note": "Same PID, different creation time: a different process. Shown as a warning, never merged."},
   "trust_class": "machine_observation", "duplicates": []},
  {"id": "tl_h_hev_01a2152f4a95…", "at": "2026-01-01T00:00:09.000Z", "at_quality": "collected", "kind": "process.first_seen",
   "source": "sentinel.live", "summary": "parent.exe (PID 10) first observed", "process": {"pid": 10, "created": "…"},
   "relation": "temporal", "correlation": {"basis": "time_window", "delta_s": 9.0,
   "note": "Recorded within 120 s of the subject; Correlation only (shared identity, attribute or time window); it is not proof that one caused the other."},
   "trust_class": "machine_observation", "duplicates": [], "evidence_ref": null, "history_ref": "hev_…"},
  {"id": "tl_h_hev_01a2152f4a9b…", "at": "2026-01-01T00:06:49.000Z", "at_quality": "collected", "kind": "process.hash_learned",
   "summary": "sample.exe (PID 4242): File hash for the image path became known", "relation": "same_identity", "…": "…"}],
 "gaps": [{"from": "2026-01-01T00:00:09.000Z", "to": "2026-01-01T00:06:49.000Z",
           "reason": "no live snapshot recorded (Sentinel stopped, collector stalled or snapshots dropped)"}],
 "page": {"limit": 50, "offset": 0, "total": 7},
 "limitations": ["Correlation only (shared identity, attribute or time window); it is not proof that one caused the other.",
                 "Summaries quote collected data (paths, command lines, finding text) that may be attacker-controlled; render as text only."]}
```

Item `kind`s: evidence kinds (`observation.*`, `intel.*`, `static.*`, `ai.interpretation`, `rules.decision`, `deep.*`,
`sandbox.report`, `history.*`), `process.created`, recorded events (`process.first_seen`, `process.ended`,
`process.flags_changed`, `process.exclusion_changed`, `process.rule_exception_changed`, `process.signature_changed`,
`process.hash_learned`, `process.hash_changed`, `connection.first_seen`, `connection.changed`, `item.added`,
`item.changed`, `item.removed`, `file.hash_changed`, `scan.completed`, `scan.failed`, `scan.events_capped`),
`rules.<journal type>` (`accepted`, `rolled_back`, `expired`, … from `sentinel.rules.list_events`, linked by proposal
investigation or matching SHA-256), `review.false_positive_journal`, `replay.rules|ai`, `watchlist.hit`. Extra fields
beyond ledger §8b: `history_ref`, `correlation`, `trust_class`, `duplicates`, `superseded_by` (evidence items).
UI: show `at_quality` next to the time, render `relation: "temporal"` and `null` as "correlated", never as "caused",
style `model_interpretation` / `external_claim` items distinctly, and render every summary as plain text.

### History (`GET /investigations/inv_…/history`)

```json
{"schema_version": 1, "investigation_id": "inv_…",
 "identity": {"type": "process", "key": "proc:4242:2026-01-01T00:00:00.0000000+00:00", "quality": "pid_created", "pid": 4242,
              "created": "…", "created_utc": "2026-01-01T00:00:00.000Z", "name": "sample.exe", "path": "C:\\Fixtures\\sample.exe",
              "sha256": ["aaaa…aaa1"]},
 "first_seen": "2026-01-01T00:00:09.000Z", "last_seen": "2026-01-01T00:06:49.000Z", "recorded": true,
 "file": {"path": "C:\\Fixtures\\sample.exe", "first_seen": "2026-01-01T00:00:09.000Z", "last_seen": "2026-01-01T00:06:49.000Z", "identities": 1},
 "versions": [{"path": "C:\\Fixtures\\sample.exe", "sha256": "aaaa…aaa1", "source": "sentinel.module:autoruns",
               "signer": "(Not verified) Fixture", "first_seen": "2026-01-01T06:00:00.000Z", "last_seen": "2026-01-01T06:00:00.000Z"}],
 "hash_changes": [{"id": "hev_…", "at": "…", "at_quality": "collected", "kind": "file.hash_changed", "summary": "File hash changed: C:\\Fixtures\\sample.exe",
                   "data": {"path": "C:\\Fixtures\\sample.exe", "from": "aaaa…aaa1", "to": "bbbb…bbb2", "previous_last_seen": "…", "source": "sentinel.module:autoruns"}}],
 "pid_reuse": [{"key": "proc:4242:2025-12-31T22:00:00.0000000+00:00", "name": "old.exe", "created_utc": "2025-12-31T22:00:00.000Z",
                "first_seen": "2026-01-01T00:00:03.000Z", "last_seen": "2026-01-01T00:00:03.000Z", "note": "Different process that used the same PID."}],
 "rule_events": [{"id": "revt_…", "seq": 4, "at": "…", "type": "accepted", "rule_id": "proc.unsigned", "sha256": "aaaa…aaa1", "basis": "same_sha256", "…": "…"}],
 "fp_reviews": [{"schema_version": 1, "id": "hfp_01a2152f4aad…", "seq": 1, "investigation_id": "inv_…", "subject": {}, "rule_id": "proc.unsigned",
                 "decision": "needs_more_info", "note": "Unsigned fixture build", "evidence_refs": [], "supersedes": null, "actor": "user",
                 "created_at": "2026-01-01T00:06:49.000Z"}],
 "replays": [{"id": "hrp_…", "mode": "rules", "status": "completed", "…": "Replay, see §3 Replay"}],
 "watch_hits": [],
 "limitations": ["Hashes are recorded only when a scan or artifact registration measured them; the recorder never hashes files itself."]}
```

`versions` for finding investigations are the scan item's `item.added|changed|removed` events.

### Graph (`GET /investigations/inv_…/graph?depth=2&limit=20`)

Node `type`: `process`, `file`, `hash`, `signer`, `connection`, `ip`, `domain`, `item`, `evidence`. Edge `type`:
`image`, `parent_of`, `owns_connection`, `remote`, `reverse_dns`, `has_hash`, `signed_by`, `references`,
`references_hash`, `about`, `claims_about`.

```json
{"schema_version": 1, "investigation_id": "inv_…", "root": "process:proc:4242:2026-01-01T00:00:00.0000000+00:00", "depth": 2, "limit": 20,
 "nodes": [
  {"id": "process:proc:4242:2026-01-01T00:00:00.0000000+00:00", "type": "process", "label": "sample.exe (PID 4242)",
   "props": {"pid": 4242, "created": "…", "created_utc": "2026-01-01T00:00:00.000Z", "identity_quality": "pid_created",
             "path": "C:\\Fixtures\\sample.exe", "signature": {"status": "NotSigned", "signer": null}, "level": 1,
             "flags": [["low", "Unsigned binary"]], "first_seen": "2026-01-01T00:00:09.000Z", "last_seen": "2026-01-01T00:06:49.000Z", "ended_at": null}},
  {"id": "connection:conn:7f2b7bcb…", "type": "connection", "label": "tcp 10.0.0.2:50000 -> 203.0.113.10:4444",
   "props": {"state": "Established", "public": true, "level": 1, "flags": [["low", "Uncommon remote port 4444"]], "first_seen": "…", "last_seen": "…"}},
  {"id": "ip:203.0.113.10", "type": "ip", "label": "203.0.113.10", "props": {"public": true}},
  {"id": "domain:c2.example.test", "type": "domain", "label": "c2.example.test", "props": {}},
  {"id": "signer:fixture corp", "type": "signer", "label": "Fixture Corp", "props": {"status": "Valid"}}],
 "edges": [
  {"id": "image:process:proc:4242:…->file:c:\\fixtures\\sample.exe", "from": "process:proc:4242:…", "to": "file:c:\\fixtures\\sample.exe",
   "type": "image", "provenance": {"source": "hist_process", "detail": "live monitor image path"}, "observed_at": "2026-01-01T00:00:09.000Z", "certainty": "observed"},
  {"id": "has_hash:file:c:\\fixtures\\sample.exe->hash:aaaa…aaa1", "type": "has_hash", "from": "file:…", "to": "hash:…",
   "provenance": {"source": "sentinel.module:autoruns", "detail": "hash measured by a scan/registration, not from the running image"},
   "observed_at": "2026-01-01T00:00:09.000Z", "certainty": "inferred"},
  {"id": "parent_of:process:proc:10:…->process:proc:4242:…", "type": "parent_of", "from": "process:proc:10:2025-12-31T23:00:00.0000000+00:00",
   "to": "process:proc:4242:…", "provenance": {"source": "hist_process", "detail": "PPID 10"}, "observed_at": "2026-01-01T00:00:09.000Z", "certainty": "observed"},
  {"id": "reverse_dns:ip:203.0.113.10->domain:c2.example.test", "type": "reverse_dns", "from": "ip:203.0.113.10", "to": "domain:c2.example.test",
   "provenance": {"source": "legacy reverse DNS (PTR)", "detail": "PTR name of the address; the process may have used another name"},
   "observed_at": "…", "certainty": "inferred"}],
 "truncated": false,
 "limitations": ["certainty 'inferred' marks relations derived rather than recorded; they are not facts.", "…"]}
```

Certainty: `parent_of` is `observed` only when the parent's creation time precedes the child's and both identities have
creation times; a PPID whose current holder started after the child is rejected (`parent_certainty: "ppid_reused"`,
no edge); a parent found by PPID only is `inferred`. `truncated` is true when the node limit, the edge cap (4×limit)
or the per-expansion fan-out (25) cut anything. Nodes at the depth limit are simply not expanded (not truncation).

### Baseline and comparison

```json
{"schema_version": 1, "id": "hbl_01a2152f4ad4…", "name": "workstation", "version": 1, "status": "draft",
 "scope": ["autoruns", "executables", "network"], "window_days": 7, "item_count": 6,
 "counts": {"autoruns": 1, "executables": 3, "network": 2}, "digest": "<sha256 of canonical items>", "notes": "",
 "created_at": "2026-01-01T00:06:49.000Z", "approved_at": null, "approval_id": null, "superseded_by": null,
 "trusted": false, "effect": "comparison reference only; never changes rules, exclusions or severity",
 "approval_action": "history.baseline_approve",
 "limitations": ["A baseline is a comparison reference only: it never trusts, allowlists, excludes or re-grades anything.", "…"]}
```

```json
{"schema_version": 1, "id": "hcmp_…", "baseline_id": "hbl_…", "baseline_name": "workstation", "baseline_version": 1,
 "baseline_status": "approved", "window_days": 1, "generated_at": "2026-01-03T00:06:52.000Z",
 "counts": {"added": 1, "removed": 3, "changed": 1, "not_rechecked": 0, "stale_exclusions": 1},
 "added": [{"key": "exe:c:\\fixtures\\new.exe", "scope": "executables", "label": "C:\\Fixtures\\new.exe",
            "attrs": {"path": "C:\\Fixtures\\new.exe", "names": ["new.exe"], "sha256": null, "signer": null, "sig_status": "NotSigned"}}],
 "removed": [{"key": "network:remote|c:\\fixtures\\sample.exe|tcp|c2.example.test|4444", "scope": "network",
              "label": "C:\\Fixtures\\sample.exe outbound c2.example.test:4444", "attrs": {"exe": "…", "direction": "outbound", "proto": "tcp",
              "remote": "c2.example.test", "port": 4444}}],
 "changed": [{"key": "autoruns:autoruns|Sample | Logon | HKCU\\Run", "scope": "autoruns", "label": "autoruns: Sample | Logon | HKCU\\Run",
              "changes": [{"field": "data.SHA-256", "kind": "hash_changed", "before": "aaaa…aaa1", "after": "bbbb…bbb2"},
                          {"field": "sha256", "kind": "hash_changed", "before": "aaaa…aaa1", "after": "bbbb…bbb2"}]}],
 "not_rechecked": [],
 "stale_exclusions": [{"type": "legacy_exclusion", "id": "x1", "kind": "host", "value": "*.old.example.test", "module": null,
                       "status": "stale", "last_matched_at": null, "reason": "matched no recorded observation in the last 1 day(s)"}],
 "truncated": false, "sources": {"live": "2026-01-03T00:06:52.000Z", "module:autoruns": "2026-01-03T04:00:00.000Z"},
 "limitations": ["'removed' means not observed in the comparison window; a process that simply was not running looks removed.",
                 "Nothing was trusted, excluded or re-graded by this comparison."]}
```

Change `kind`: `hash_changed`, `signature_changed`, `version_changed` (sigcheck `Date`, version fields), `changed`.
Items whose source (scan module / live recording) has not run since the baseline was created are listed in
`not_rechecked`, never as removed. `stale_exclusions[].status`: `stale` (source covered in the window, nothing
matched), `unverifiable` (source not recorded in the window), `not_observed` (active rule exception whose SHA-256 no
recorded observation carried — weak signal because hashes are known only from scans/registrations). With
`investigation_id`, the comparison is also stored as `history.baseline_diff` evidence (`machine_observation`).

Baseline items: `executables` = recorded image paths (names, known hash, signer/status); `services`,
`scheduled_tasks`, `autoruns`, `signatures` = latest recorded scan items (autoruns rows by category, persistence/tasks
text sections, sigcheck rows; volatile `VT detection` ignored); `network` = public outbound endpoints (reverse-DNS name
when known) and listening ports per executable.

### Replay

`POST /investigations/inv_…/replay {"mode":"rules"}` → 202 `{"job": {"type": "history.replay_rules", …}, "estimate":
{"seconds": null, "cost": null, "executes_anything": false}, "replay": Replay}`; when the job ends:

```json
{"schema_version": 1, "id": "hrp_01a2152f4ac5…", "investigation_id": "inv_…", "mode": "rules", "status": "completed", "job_id": "job_…",
 "original": {"evidence": [{"id": "ev_…", "kind": "observation.process", "digest": "964e2b85…", "observed_at": "2026-01-01T00:00:00.000Z",
                            "flags": [["low", "Unsigned binary"]]}], "bundle_digest": "e77527c0…"},
 "replayed": {"results": [{"evidence_id": "ev_…", "kind": "observation.process", "original": [["low", "Unsigned binary"]],
                           "replayed": [["low", "Unsigned binary"]], "added": [], "removed": [], "status": "same", "notes": []}]},
 "comparison": {"counts": {"same": 1, "different": 0, "partial": 0, "not_replayable": 0}, "changed_evidence": [], "all_same": true},
 "versions": {"replay_tool": "sentinel.history.replay/1", "legacy_source_digest": "c0a7071e…", "rules_revision": null, "original_rule_revision": null},
 "limitations": ["Replay re-runs the current legacy rule code on stored records; it never executes the sample or any tool.", "…"],
 "created_at": "…", "completed_at": "…", "executed_anything": false}
```

Rules replay re-runs `assess_proc`, `assess_conn`, `flag_text` (text findings, line by line with their recorded
section), `judge_vt` (autoruns rows) and `staging_grade` (sigcheck rows) from `ctx.legacy.rules_source()` on stored
`observation.*` records and compares with the stored baseline detection (active + excluded + rule-suppressed flags,
severity adjustments undone). Memory and msert findings are `not_replayable`. A result is `different` with
`added`/`removed` flags; `partial` when an input was missing (e.g. connection owner record). AI replay
(`{"mode":"ai", "provider_id", "model"?, "ai_mode"?, "budget"?, "approval_id"?}`) submits an `ai.explain` job through
`ctx.services["ai"]` with the same provider/budget/cloud-approval (`ai.cloud_transfer`) checks as
`POST /analysis/explain`; `original.analysis` is the latest earlier AI explain analysis and `comparison` reports
`verdict_same`, `confidence_same`, `model_same`, `evidence_same`, `prompt_same`, `cached`, `from`, `to`.
Replay rows are immutable once completed (SQLite triggers); evidence and analyses are never modified.

### Export

`POST /investigations/inv_…/export {"format":"md"}` →

```json
{"schema_version": 1, "id": "hexp_01a2152f4af0…", "filename": "sentinel-inv_…-20260103T000652.md", "media_type": "text/markdown; charset=utf-8",
 "content": "# Sentinel investigation report\n\n- Investigation: inv\\_01a2…\n- Target: sample\\.exe \\(PID 4242\\) process\n…",
 "size": 5396, "sha256": "89329c05…", "include_raw": false, "redacted": true, "created_at": "2026-01-03T00:06:52.000Z",
 "limitations": ["Open the file locally; it references no external resources."]}
```

`{"format":"md","include_raw":true}` without approval → 403 `{"error": {"code": "approval_required", "details":
{"approval_request": {"action": "history.export_raw", "target": {"investigation_id": "inv_…"}, "params": {"format": "md"}, "confirm": true}}}}`.

Report content: investigation (target, status, notes, deterministic rule severity), limitations, timeline (≤1000 items)
+ gaps, evidence summaries (≤2000 rows) with trust class, source, digest and limitations, identity history, replays,
source references `{ref, kind, source, trust_class, provenance, digest}`. Default: everything passes through
`ctx.redactor` (user/computer names, emails, SIDs, private IPv4, CLI secrets → placeholders) and raw evidence `data`
is omitted. Raw (approved): unredacted `data` per evidence row (≤64 KiB each, `data_truncated` beyond). Rendering:
HTML via `html.escape` only into `<table>/<pre>/<ul>` text, one hashed inline stylesheet, `<meta http-equiv=
"Content-Security-Policy" content="default-src 'none'; style-src 'sha256-…'; img-src 'none'; … script-src 'none'; base-uri 'none'; form-action 'none'">`,
`<meta name="referrer" content="no-referrer">`, no links, images, scripts, forms or external URLs as markup; Markdown
with every markup character backslash-escaped (no links/images/autolinks/HTML can form) and raw data in fences longer
than any backtick run inside; JSON with `<`, `>`, `&` escaped as `\u003c`, `\u003e`, `\u0026`. Every format (raw data
included) has bidi embedding/override/isolate controls (U+202A–202E, U+2066–2069) stripped, so a sample-controlled
`invoice<U+202E>fdp.exe` cannot display reordered. Max 8 MiB (413).
Each export is logged in `hist_export` (sha256, size, raw flag, approval id) and audited; the content is not stored.

### Watchlists, hits, reviews, health, storage

```json
{"schema_version": 1, "id": "hwl_01a2152f4a9f…", "name": "C2 address", "kind": "ip", "value": "203.0.113.10", "note": "from report",
 "created_at": "2026-01-01T00:06:49.000Z", "deleted_at": null, "status": "active", "hits": 1, "last_hit_at": "2026-01-01T00:06:49.000Z",
 "notification": "local only (rows readable via GET /watchlists/hits); no lookups, no AI", "retroactive_hits": 1}
```

```json
{"items": [{"schema_version": 1, "id": "whit_…", "seq": 1, "watchlist_id": "hwl_…", "at": "2026-01-01T00:06:49.000Z",
            "subject_type": "connection", "subject_key": "conn:7f2b7bcb…", "summary": "203.0.113.10:4444 c2.example.test",
            "data": {"pid": 4242, "proc_key": "proc:4242:…", "ra": "203.0.113.10", "rp": 4444, "host": "c2.example.test", "matched": "ip"},
            "retroactive": true}],
 "page": {"limit": 50, "offset": 0, "total": 1}, "next_after": 1}
```

Watchlist values are exact (normalized: lower-case, `ipaddress` canonical form, absolute path key); only `host`
accepts a leading `*.`, followed by a registrable name beyond the public suffix (`*.example.test`, `*.example.co.uk`;
`*.com`, `*.co.uk`, `*.com.au`, `*.github.io` → 422). Public suffixes are a built-in approximation, not the Public Suffix
List (no download): any single label, a generic second-level label (`co`, `com`, `net`, `org`, `gov`, `ac`, `edu`, `ne`,
`or`, ... — `PUBLIC_SLDS` in `history/service.py`) under a two-letter country TLD, and a few shared-hosting suffixes
(`PUBLIC_SUFFIXES`). Rarer registry suffixes (e.g. `*.pvt.k12.ma.us`, `*.kyoto.jp`) are not recognised and are accepted;
watchlists only notify, they never allowlist or re-grade. A hit is recorded once per
(watchlist, subject); new entries are matched retroactively against
the last 30 days of recorded observations (`retroactive: true`). Poll `GET /watchlists/hits?after=<next_after>` for
local notifications. Kinds match: `sha256`/`path`/`name`/`signer` → processes and scan items (hash/path/signer only
when recorded); `ip`/`host`/`port` → connections.

Review: `{"schema_version": 1, "id": "hfp_…", "seq": 1, "investigation_id": "inv_…", "subject": {}, "rule_id": "proc.unsigned",
"decision": "needs_more_info", "note": "…", "evidence_refs": [], "supersedes": null, "actor": "user", "created_at": "…"}`.
`decision` in `false_positive, true_positive, benign_expected, needs_more_info, inconclusive`. Append-only (triggers);
corrections use `supersedes`. A review never changes rules or severity; proposing an exception stays with
`POST /rule-proposals` (Agent 5).

Detector health: `detectors[]` = `{"id": "live", "kind": "monitor", "status": "ok|degraded|stale|never", "reason",
"last_observed_at", "coverage_ratio", "covered_seconds", "window_hours": 24, "intervals", "gaps": [{from, to, seconds}],
"errors", "last_error", "recorder": {live_calls, module_calls, accepted, dropped_full, dropped_throttled, processed,
errors, last_batch_ms, queue_size, queue_capacity, worker_alive, …}}`, `{"id": "signatures", "status": "ok|partial|unknown",
"processes", "without_signature"}` and per scan module `{"id": "module:<id>", "kind": "scan", "status": "ok|error|never",
"reason", "last_finished_at", "last_success_at", "ran_elevated", "items", "items_truncated", "runs_recorded",
"recent": [{finished_at, status, flag_counts}]}`; `hooks: {live, module}` tell whether server.py wiring is active.

Storage: `{"database": {"size_bytes", "wal_bytes", "free_pages_bytes"}, "disk": {"total_bytes", "free_bytes"},
"tables": [{"name": "hist_event", "rows", "oldest", "newest", "cleanup": "retention"}, …, {"name": "hist_baseline",
"rows", "cleanup": "never"}], "retention": {"days": 90, "setting": "history.retention_days", "cutoff", "eligible":
{table: rows}}, "cleanup": {"route", "approval_action": "history.storage_cleanup", "approval_request": {…}}}`.

## 4. Python interfaces

- `ctx.services["history"]` = `HistoryService`: `.recorder` (`Recorder`), `.baselines` (`Baselines`), `.replays`
  (`Replays`), `create_watch`, `list_watch`, `delete_watch`, `list_hits`, `add_review`, `list_reviews`, `health`,
  `storage`, `cleanup`, `close(timeout=10.0)` (called by `App.close()` before `jobs.shutdown()`/`db.close_all()`:
  stops and joins the recorder worker).
- `Recorder.offer_live(procs, conns, ts) -> bool`, `offer_module(mid, result, source="hook") -> bool`,
  `offer_error(source, message) -> bool` (all non-blocking), `process(item)` (worker step, used by tests),
  `process_module(mid, result, source)` (idempotent by content digest), `sync_modules()` (lazy recording from
  `ctx.legacy.module_raw`; called by baselines and health), `stats`, `drain(timeout)`, `stop(timeout=10.0) -> bool`
  (signals the worker, joins it with a bounded wait; True once the worker has exited).
- `sentinel.history.hooks`: `recorder_for(app)`, `record_live(app, procs, conns, ts)`, `record_live_error(app, message)`,
  `record_module(app, mid, result)` — never raise, return False when nothing was queued.
- `sentinel.history.timeline`: `build_timeline(ctx, inv_id, window_s=120) -> (subject, items, gaps, limitations)`,
  `identity_history(ctx, inv_id)`; `sentinel.history.graph.build_graph(ctx, inv_id, depth, limit)`;
  `sentinel.history.export.export(ctx, inv_id, fmt, include_raw=, approval_id=, request_id=)`, `build_report`, `render`.
- Consumed neighbours (read-only): `ctx.evidence`, `ctx.investigations`, `ctx.legacy.{module_ids, module_raw, exclusions,
  rules_source}`, `sentinel.rules.list_events` / `current_revision` / `RulesService.list_proposals|list_exceptions`,
  `AIService.{provider_for_use, plan, cache_lookup, check_reachable, canonical_params, consume_cloud_approval, estimate,
  job_timeout, list_analyses, get_analysis}`. Static-analysis, deep and sandbox evidence are consumed as generic
  evidence rows (kind/source/trust class/observed_at; `intel.*` `indicator` fields become graph claims).

## 5. Settings and feature flags

| Setting | Default | Meaning |
|---|---|---|
| `history.recording_enabled` | `true` | Record live snapshots (worker drops them when false; the hook still returns at once). |
| `history.throttle_s` | `60` (5–3600) | last_seen of an unchanged process/connection is written at most once per N s; changes are written immediately. |
| `history.retention_days` | `90` (1–3650) | Default cleanup cutoff. Nothing is deleted automatically. |

Feature flags: `history.recording` (available while the worker runs; enabled once a live hook call was seen and
recording is on), `history.timeline`, `history.baselines`, `history.graph`, `history.watchlists`, `history.export`,
`history.storage_cleanup`, `history.replay_rules` (needs legacy rule functions), `history.replay_ai` (needs the AI
package). Actions with binders: `history.baseline_approve`, `history.export_raw`, `history.storage_cleanup`.
Job type: `history.replay_rules` (light pool, 120 s).

## 6. Recorder behaviour

Hot path: increments a counter, checks a monotonic-clock minimum interval (1 s; faster calls are dropped as
`dropped_throttled`), and `put_nowait`s a reference on a 16-slot queue (`dropped_full` when full). No copying, no
JSON, no locks besides the queue's. One daemon worker (`sentinel-history-recorder`) started by `init` writes each
snapshot in one SQLite transaction: process identities (insert on first sight; change events on flag/level,
exclusion, rule-suppression, signature or known-hash change; throttled last_seen), process end (`process.ended`,
`estimated` between the last and the first missing snapshot), connections keyed by owner identity + 5-tuple, live
coverage intervals (gap > 30 s → `monitor.gap` event), collector errors (counted, one `monitor.error` event per minute),
scan results (items keyed by legacy row key or `section | line`; first scan is the reference, later scans emit
`item.added|changed|removed`, at most 500 events per scan then `scan.events_capped`; scanner-recorded SHA-256 →
`hist_file_version`, a new hash for a known path → `file.hash_changed`), watchlist hits. In-memory state is bounded
(50 000 identities/connections, then pruned to the current snapshot / last hour). Shutdown: `HistoryService.close()`
(run by `App.close()` before the job manager and database close) sets the stop flag and joins the worker; a batch in
progress aborts at its next row, its transaction rolls back (that snapshot is simply not recorded) and in-memory state
is reset, so the worker no longer uses its database connection once `close()` returns. Queued items are discarded.

## 7. Storage tables (migration 700)

Retention-managed (approval-gated cleanup by age): `hist_process`, `hist_conn`, `hist_event` (immutable rows),
`hist_coverage`, `hist_scan`, `hist_item`, `hist_file_version`, `hist_watch_hit`, `hist_baseline_compare`.
Never deleted: `hist_baseline` (content immutable, no delete), `hist_fp_review` (append-only), `hist_replay`
(originals immutable, final once completed, no delete), `hist_export`, `hist_watchlist` (soft delete).
Foreign keys only to foundation `investigations`.

## 8. Security properties

- No outbound traffic, DNS, subprocess or AI from recording, timeline, graph, baselines, watchlists, health, storage,
  export or rules replay (tests assert `FakeTransport.sent == []`, `FakeResolver.calls == []`, no outbound audit rows,
  `subprocess.Popen`/`run`/`os.system` patched to fail during replay).
- Every untrusted string (process names, paths, command lines, titles, finding text, model and intel output) is data:
  stored as-is, rendered escaped; the HTML report cannot run script or load anything.
- Approvals: baselines, raw export and cleanup are bound to exact content/row counts and consumed atomically.
- Audit records (`system`/`investigation` categories, redacted): baseline create/approve, watchlist create/delete,
  FP review, export (format, raw flag, sha256), storage cleanup (cutoff, deleted counts).

## 9. server.py wiring (lead applies; exact patch, verified by `tests/history/test_server_patch.py`)

1. Imports, directly after the `sentinel.rules.hooks` try/except block (after the line
   `    def active_flags(mid, flags, table, engine): return flags`):

```python

try:  # sentinel.history observation recording; legacy behaviour is unchanged if unavailable
    from sentinel.history.hooks import record_live, record_live_error, record_module
except Exception:  # noqa: BLE001
    def record_live(app, procs, conns, ts): return False
    def record_live_error(app, message): return False
    def record_module(app, mid, result): return False
```

2. `live_loop`, after the `with LOCK:` block that publishes the snapshot (same indentation as `with LOCK:`):

```python
            plist, conns = apply_live(list(procs.values()), conns, engine_for(V1))
            with LOCK:
                LIVE.update(procs=plist, conns=conns, consent=consent, ts=now, error=None)
            record_live(V1, plist, conns, now)
```

   and in its `except` branch, after `LIVE["error"] = …` (outside the lock):

```python
        except Exception as e:  # keep the loop alive; surface the error in the UI
            with LOCK:
                LIVE["error"] = f"{type(e).__name__}: {e}"
            record_live_error(V1, f"{type(e).__name__}: {e}")
```

3. `run_module`, after the final `save_result(mid)`:

```python
    r["finished"] = datetime.now().isoformat(timespec="seconds")
    save_result(mid)
    record_module(V1, mid, dict(r))
```

The live hook receives the already-published lists (the loop never mutates them afterwards); the module hook gets a
shallow copy. Results saved by `/api/shutdown` and results from before this run are recorded lazily from
`module_raw` (`sync_modules`, called by baselines and detector health). `record_*` with `V1 = None` do nothing.

## 10. Limitations

- Recording only sees what the live monitor sees every ~3 s: short-lived processes between snapshots are missed;
  `process.ended` is an estimate; gaps are listed, never filled.
- last_seen is throttled (`history.throttle_s`): it can lag by up to that many seconds for unchanged identities.
- Hashes come only from scans/artifact registration (by path, at scan time): a process is linked to a hash by path,
  never by its running image (`has_hash` from a process' file is `inferred`).
- WMI creation times are recorded as reported (local offset, 7 fractional digits); identity strings keep the raw value.
- Legacy module times are naive local time; a time-zone change between scan and read shifts them.
- PPID reuse is detected only when the current PPID holder started after the child; parents never observed are not linked.
- Reverse-DNS names are PTR results from the legacy resolver, not names the process resolved.
- Baseline `removed` = not observed in the window; executables that were not running look removed.
- Rules replay compares baseline detection with today's rule code; the rule revision at capture time was not recorded
  for pre-existing evidence. Inputs the snapshot lacked (external-connection count, owner signature) are noted per result.
- Text-module items are keyed by section + line; a line whose text changes is a removal plus an addition.
- Cleanup frees pages inside the shared SQLite file; the file does not shrink (no VACUUM).

## 11. Performance (synthetic dataset, `tests/history/test_performance.py`)

Windows 11, Python 3.10.0, SQLite 3.35.5, temp-dir DB (WAL). Dataset after 400 snapshots (300 processes + 400
connections each, 3 % process churn per tick incl. PID reuse, periodic flag flips, 5 autoruns scans × 400 rows):
`hist_process` 3 891, `hist_conn` 5 200, `hist_event` 13 189, `hist_item` 400, `hist_file_version` 632.
Median over 5 runs (3 for baseline/export), end-to-end over the loopback HTTP test client:

| Operation | ms |
|---|---|
| `GET /investigations/:id/timeline?limit=200` | 13.6 |
| `GET /investigations/:id/history` | 3.0 |
| `GET /investigations/:id/graph?depth=2&limit=100` | 4.2 |
| `GET /investigations/:id/graph?depth=4&limit=500` | 44.5 |
| `POST /baselines` (all scopes) | 64.5 |
| `POST /baselines/:id/compare` | 73.9 |
| `POST /investigations/:id/export` (html) | 21.2 |
| `GET /detectors/health` | 5.7 |
| `GET /storage` | 21.7 |
| Worker: one 300-process/400-connection snapshot, p50 / p95 | 28.3 / 51.2 |

Hook latency (same 5 000-call loop as `tests/history/test_recorder.py`, 300/300 snapshot, worker stopped so the queue
is full): measured p50 1.8 µs, p99 2.4 µs, max 23.8 µs, mean 1.9 µs; 16 accepted, 4 984 dropped and counted. The test
asserts p99 < 1 ms and that 4 concurrent callers × 500 calls never block (max < 50 ms).
