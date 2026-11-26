# Sentinel v1 triage package — `sentinel.triage`

Open-ended investigations: type any question, or point Sentinel at a folder. Two new investigation target types, `search`
and `folder`, each driven by a cancellable job with hard limits. Package entry: `sentinel.triage` (`MIGRATIONS` =
version 800 `triage_core`, `init`, `register`, `features`). Python 3.10 stdlib only. **Nothing is executed, nothing is sent
anywhere, no model is involved.** The AI (`/analysis/explain`, chat) can then explain what was found and answer
questions about it; there is no autonomous tool loop.

## 1. Honest scope

- **Search is deterministic matching** across the local data Sentinel has: running processes, network connections, every
  saved scan module's output lines and table rows, registered artifacts, and file *names and paths* under the chosen
  folders. File contents are never read; a hit is a lead, not a finding; "no hits" does not mean "absent" or "safe".
- **Folder analysis is a ranked list for review, not a verdict.** A file with no factors was not found suspicious by
  these checks, which is not the same as clean.

## 2. Target types (foundation additions)

`POST /investigations` (and the shortcuts below) accept these `TARGET_SCHEMA` shapes:

| Type | Fields | Snapshot evidence |
|---|---|---|
| `search` | `query` (1–500 chars, whitespace collapsed, control characters removed), `scopes?` (≤ 5 existing local folders) | `observation.search`, **trust class `user_assertion`**: `record = {query, scopes, scope_mode: "default"\|"custom"}`. The text is untrusted input and only ever data. |
| `folder` | `path` (existing local folder; not a drive root, UNC, device, link or junction), `recursive?` (default true), `max_files?` (default 500, max 2000) | `observation.folder`, `user_assertion`: `record = {path, recursive, max_files}` |

`GET /investigations?target_type=search\|folder` filters by the new types. A `POST /investigations` for these types
creates only the snapshot; start the job with `POST /investigations/:id/triage/run`.

Migration 800 widens the `investigations.target_type` CHECK with SQLite's documented `writable_schema` procedure (the
change only relaxes a constraint, so existing rows stay valid) and verifies the rewrite inside its transaction; see
`sentinel/triage/migrations.py`.

## 3. Endpoints

| Route | Result |
|---|---|
| `POST /investigations/search {query, scopes?, notes?}` | `202 {investigation, job, estimate}` — creates the investigation and queues `triage.search` |
| `POST /investigations/folder {path, recursive?, max_files?, notes?}` | `202 {investigation, job, estimate}` — creates the investigation and queues `triage.folder` |
| `POST /investigations/:id/triage/run {}` | `202 {job, estimate}` — (re)run the job of a search or folder investigation |
| `GET /investigations/:id/triage/hits?source&job_id&limit&offset` | search hits of the latest run (best first) + `source_counts`, `job`, `sources` |
| `GET /investigations/:id/triage/files?sort&order&kind&band&job_id&limit&offset` | folder file rows of the latest run + `band_counts`, `job` |
| `GET /triage/terms?q=` | the terms the extraction rules find in `q` (pure; no search is run) |
| `GET /triage/locations` | the well-known places searched when a question names no folder |

Jobs: `triage.search` (light pool, cancellable, `stage` = identify / processes / connections / scan_modules / artifacts /
files, `partial` after each source), `triage.folder` (**heavy** pool, `stage` = enumerate / classify / register /
analyse with measured `progress`). Both write evidence even when cancelled or timed out. Job state `partial` means the
*coverage* was cut short by a limit (entries, files, time, analysis cap) — never merely that results were capped.

### Hit (`GET …/triage/hits` item)

```json
{"id": "hit_…", "source": "process", "kind": "process", "title": "chrome_update.exe (PID 100)",
 "detail": "C:\\Users\\x\\AppData\\Roaming\\chrome_update.exe · matched in name, path",
 "matched": ["chrome_update.exe"], "score": 3, "severity": "med",
 "target": {"type": "process", "pid": 100, "start": "2026-01-01T00:00:00.0000000+00:00"},
 "file_path": "C:\\Users\\x\\AppData\\Roaming\\chrome_update.exe", "artifact_id": null, "created_at": "…Z"}
```

`source` ∈ `process`, `connection`, `scan_module`, `artifact`, `file`. `kind` ∈ `process`, `connection`, `module_line`,
`module_row`, `artifact`, `file`, `folder`. `target.type` is what the UI can investigate: `process`, `connection`, `finding`
and `artifact` targets are valid `POST /investigations` targets as given; a `file` target (`{type, path}`) is registered
with `POST /artifacts` then investigated as an artifact; a `folder` target starts `POST /investigations/folder`.
`file_path` (processes, connections, files) is the image path for "analyze file". `severity` comes from the legacy
deterministic rules where the source graded the item; it is never invented.

### File row (`GET …/triage/files` item)

`{id, path, rel_path, name, kind: pe|script|archive|elf|other, size, modified, sha256, artifact_id, status, score, band,
factors: [{id, points, label, evidence}], analysis, note, evidence_id}`. `status` ∈ `listed`, `hashed`, `analyzed`,
`analysis_failed`, `register_failed`, `skipped_large`, `unreadable`. `band` ∈ `high` (≥ 8), `medium` (≥ 4), `low` (≥ 1),
`none`. `analysis` holds `{static_id, signature, packing, file_entropy, section_entropy_max, capabilities, indicator_counts,
intel}`. Names and paths are untrusted text; control and bidirectional-override characters are removed and the
`bidi_name` factor flags a name that had them.

## 4. Term extraction (search)

Fixed order; a span used by one rule is removed before the next: (1) quoted phrases, (2) registry keys, (3) Windows paths,
(4) hashes (64 hex = sha256, 40 = sha1, 32 = md5), (5) IPs and IPv4 prefixes (`185.x.x.x`, `185.220.*`, `185.220.101`),
(6) file names with a known extension, (7) domains, (8) numbers of 1–5 digits, (9) plain words (≥ 3 characters, stop words
such as "is", "safe", "what" removed). At most 12 terms. A candidate matches when it contains a term (case-insensitive,
IPs and numbers on token boundaries). When the question contains an indicator (anything but a plain word or number), a
candidate must match an indicator. Candidates rank by the summed weights of the distinct terms matched (hash 5, path /
IP / registry 4, phrase / domain / file name 3, IP prefix 2, word / number 1). A question that is the path of an existing
file registers that file as an artifact (the only place a file is hashed during a search); an existing folder path is
offered as a folder scan.

Limits (settings `triage.*`, hard caps in code): ≤ 100 hits per source and `triage.search_max_hits` (default 300) overall;
file system entries ≤ `triage.search_max_entries` (60 000) shared across locations; `triage.search_max_seconds` (120);
≤ 20 000 lines per scan module; ≤ 1000 artifacts. Without a chosen folder the search looks at file names in: Temp, Downloads,
Desktop, Public, ProgramData, AppData Roaming, AppData Local (those that exist; breadth-first; reparse points skipped).

Evidence: `observation.search_summary` (terms, locations, per-source coverage, `complete`, `results_capped`),
`observation.search_hit` (one per source, best 15 hits with `target`; all hits are in the hit list). All
`machine_observation`; the question stays in the `user_assertion` snapshot. The AI context includes all of them and
presents the question as data.

## 5. Folder analysis

`triage.folder`: enumerate breadth-first (never following links; `max_files`, 50 000 entries, depth 16) → classify each
file from its first 4 KiB (PE, script, archive, ELF, other) → register PE/script/archive files as artifacts (SHA-256;
files over `triage.folder_max_file_bytes`, default 64 MiB, are only listed) → run the existing basic **static analysis
in-process** on up to `triage.folder_max_analyzed` (200) PE files (non-executing parser in its isolated worker; one file
failing never fails the job) → score. The Autoruns VirusTotal results from the user's last Autoruns scan are used when
present (local, no request). Time limit `triage.folder_max_seconds` (900): files not reached are only listed.

### Factors (additive; every factor names what it is and where it came from)

| Factor | Points | Applies when |
|---|---|---|
| `intel_flagged` | +6 | the last Autoruns scan lists the file's SHA-256 with VirusTotal detections |
| `signature_invalid` | +5 | Authenticode signature present but does not validate |
| `bidi_name` | +4 | the name contains text-direction control characters |
| `disguised_extension` | +4 | PE content under a document, image, archive or media extension |
| `double_extension` | +3 | e.g. `invoice.pdf.exe` |
| `capability:<category>` | +1…4 | medium/high-confidence imported/referenced/observed capability (cap +8 in total; `injection` and `credential_access` 4, `keyboard_monitoring` 3, `privilege`/`persistence`/`screen_capture` 2, others 1) |
| `packed` | +3 / +2 | static analysis suspects packing (high confidence / otherwise) |
| `high_entropy` | +2 | file entropy ≥ 7.2 or a section ≥ 7.4 |
| `malformed_pe` | +2 | claims to be a PE but does not parse |
| `unsigned` | +2 | PE without Authenticode signature |
| `unusual_extension` | +1 | PE under an extension other than exe/dll/sys/scr/cpl/ocx… |
| `signature_unverified` | +1 | Windows could not verify the signature |
| `network_indicators` | +1 | URLs or IPs in strings (never contacted) |
| `staging_location` | +1 | executable or script under Temp, AppData, Downloads, ProgramData or Public |
| `script_file` | +1 | a script (contents not analysed) |

Evidence: `observation.folder_scan` (counts by kind/status/band, walk statistics, `complete`, top 25 ranked files),
`observation.folder_file` (the 15 best-scoring files with factors). Limitations always state that a score is not a
verdict and that no factors is not "clean".

## 6. Settings

`triage.search_max_hits`, `triage.search_max_entries`, `triage.search_max_seconds`, `triage.folder_max_seconds`,
`triage.folder_max_analyzed`, `triage.folder_max_file_bytes` (`GET /settings`).

## 7. Tests

`tests/triage/`: term extraction and matching, the walker (caps, links, cancellation), search (sources, typed targets
really investigable, caps, time/entry limits, cancellation, AI context), folder (classification, ranking, per-file
failure, caps, links, time limit, cancellation, no process started with a sample path), scoring, and the in-place
migration of an existing database.
