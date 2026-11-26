# Sentinel v1 deep analysis: API and interfaces (Agent 6)

Package `sentinel.deep` (migrations 500–599). It covers optional Ghidra headless decompilation of registered PE
artifacts, stored function metadata (cross-references, capability links, selected pseudocode) with search, manual
registration of user-supplied reference builds, and descriptive artifact-vs-reference comparison. Nothing here executes
an analyzed file, downloads anything or opens a network connection.

All routes are under `/api/v1` and go through the foundation checks (auth, Host/Origin, body caps, schema). Errors use
the foundation envelope. Lists return `{"items", "page": {"limit", "offset", "total"}}` and accept `?limit=` (1–200,
default 50) and `?offset=`. The shapes extend LEDGER §8b "Deep analysis": every frozen field is present, and extra
fields are additive.

## 1. Routes

| Method & path | Body / query | Response |
|---|---|---|
| `GET /deep/tools` | | items: one entry, `ghidra` |
| `GET /deep/tools/:id` | | tool item |
| `POST /deep/tools/:id/config` | `{path: string\|null}` | tool item (`null` unconfigures) |
| `POST /deep/tools/:id/test` | `{}` | 202 `{job}` (light job `deep.tool_test`; re-hashes, never executes) |
| `POST /analysis/decompile` | `{artifact_id, investigation_id?, max_functions?}` | 202 `{job, estimate}` (heavy job `deep.decompile`) |
| `GET /decompilations/:id` | | decompilation record (additive route) |
| `GET /artifacts/:id/functions` | `?offset&limit&q&capability` | paginated functions of the latest decompilation that has data |
| `GET /artifacts/:id/functions/:function_id` | | one function with `pseudocode`, `calls`, `called_by`, `strings` |
| `POST /deep/functions/share` | `{investigation_id, artifact_id, function_ids[1..50], include_pseudocode?[≤10], approval_id?}` | `{evidence, pseudocode_included}` |
| `POST /references/register` | `{path, vendor, product, version, arch, channel, source_note?}` | 201 Reference |
| `GET /references` | | list of Reference |
| `GET /references/:id` | | Reference |
| `POST /analysis/compare` | `{artifact_id, reference_id, investigation_id?}` | 202 `{job}` (heavy job `deep.compare`) |
| `GET /comparisons` | `?artifact_id&reference_id` | list of Comparison |
| `GET /comparisons/:id` | | Comparison |

Errors specific to these routes:

| Situation | Status / code |
|---|---|
| unknown artifact, reference, decompilation, comparison, function or tool | 404 `not_found` |
| artifact or reference file status not `valid` at submit | 409 `artifact_changed` |
| no completed static analysis for these bytes (decompile: the artifact; compare: either file) | 409 `conflict`, `details.reason = "static_analysis_required"` (compare adds `details.missing: [{role, artifact_id}]`) |
| artifact is not PE32/PE32+ according to static analysis | 422 `validation_failed`, `errors[0].code = "unsupported_format"` |
| artifact larger than `deep.max_file_bytes` | 413 `payload_too_large` |
| Ghidra unconfigured, changed or missing; action `deep.decompile` disabled | 503 `feature_unavailable` |
| `approval_id` given to `/deep/functions/share` (cloud code transfer) | 503 `feature_unavailable` (`deep.code_transfer`) |
| `include_pseudocode` names a function not in `function_ids` | 422, `errors[0].code = "not_selected"` |
| Ghidra config path rejected | 422, `errors[0].code` (see §4) |
| reference file is not a PE | 422, `errors[0].code = "not_pe"` |

### 1.1 Tools

```json
{"id": "ghidra", "name": "Ghidra (headless)", "description": "...", "configured": true, "available": true,
 "version": "11.1.2", "release": "PUBLIC", "status": "ok", "reason": null,
 "path": "C:\\Tools\\ghidra_11.1.2_PUBLIC", "headless_path": "C:\\Tools\\ghidra_11.1.2_PUBLIC\\support\\analyzeHeadless.bat",
 "pin_digest": "6c1f…", "configured_at": "…Z", "checked_at": "…Z", "limitations": ["…"]}
```

`status` takes one of these values: `unconfigured`, `ok`, `changed` (a pinned file differs, or an optional pinned
file appeared; reconfigure), `missing`. `available` is `status == "ok"` with a known version. The version comes from
`Ghidra\application.properties` (`application.name=Ghidra`, `application.version`, `application.release.name`), which
is read as a file. Nothing is executed to probe the version. `POST /deep/tools/ghidra/test` repeats the pin check
and the properties read.

### 1.2 Decompile job

Job stages run `verify` → `decompile` → `parse`. Outcomes:

| Outcome | Job state | `job.error.code` | Stored decompilation `status` |
|---|---|---|---|
| complete export | `completed` | | `completed` (cached) |
| export cut short (no end record, Ghidra timeout, output cap, `deep.max_output_bytes`) | `partial` | `partial` | `partial`, functions kept |
| user cancellation | `cancelled` | `cancelled` | `cancelled`, functions exported so far kept (only if both identities still verify) |
| job time limit | `partial`/`failed` | `timeout` | `partial` |
| Ghidra changed/unconfigured, action disabled | `blocked` | `feature_unavailable` | `blocked` |
| registered file changed (before reading, during or after the run) | `blocked` | `artifact_changed` | `blocked`, no functions |
| private working copy changed during the run | `failed` | `analysis_input_changed` | `failed`, no functions |
| no usable export | `failed` | `tool_output_invalid` | `failed` |
| Ghidra could not start | `failed` | `tool_start_failed` | `failed` |

Job `result`: `{decompilation_id, artifact_id, status, cached, function_count, pseudocode_count, evidence_refs}`; and
`result_refs`: `decompilation`, `analysis` (kind `deep.decompile`), `evidence` (when `investigation_id` is given).

`GET /decompilations/:id`:

```json
{"schema_version": 1, "id": "dec_…", "artifact_id": "art_…", "sha256": "…", "artifact_status": "valid", "status": "completed", "cached": false,
 "data_id": "dec_…", "tool": {"id": "ghidra", "version": "11.1.2", "pin_digest": "…", "script_sha256": "…"},
 "settings": {"max_functions": 50000, "max_pseudocode_functions": 200, "max_pseudocode_chars": 30000},
 "program": {"ghidra_version": "11.1.2", "program": {"language": "x86:LE:64:default", "compiler": "windows",
             "executable_format": "Portable Executable (PE)", "image_base": "140000000"}},
 "function_count": 7, "pseudocode_count": 6, "truncated": false,
 "run": {"exit_code": 0, "duration_s": 41.2, "timed_out": false, "contained": true}, "error": null,
 "evidence_refs": [], "investigation_id": null, "job_id": "job_…", "limitations": ["…"],
 "provenance": {"source": "sentinel.deep", "tool": "ghidra", "tool_version": "11.1.2", "collected_at": "…Z"},
 "created_at": "…Z"}
```

`data_id` names the run whose function rows this record uses (on a cache hit, that is the original run).

### 1.3 Functions

`GET /artifacts/:id/functions` returns the latest decompilation that has data, even if it is `partial` or
`cancelled`; the page reports that run's `status`. `q` is a case-insensitive substring of the name, the address
(`0x` optional) or the imported API names; it is literal, with no wildcards, and at most 200 characters. `capability`
filters by static category (`injection keyboard_monitoring screen_capture cryptography persistence network
credential_access process_creation privilege`).

```json
{"items": [{"id": "fn_140001400", "name": "FUN_140001400", "address": "140001400", "size": 300, "is_thunk": false,
            "xrefs_in": 1, "xrefs_out": 3, "capability_links": ["injection"], "capability_ids": ["cap_df5d414f4882678a"],
            "has_pseudocode": true,
            "imports": ["KERNEL32.DLL!VirtualAllocEx", "KERNEL32.DLL!WriteProcessMemory", "KERNEL32.DLL!CreateRemoteThread"]}],
 "page": {"limit": 50, "offset": 0, "total": 1}, "decompilation_id": "dec_…", "status": "completed",
 "tool": {"id": "ghidra", "version": "11.1.2"}, "truncated": false,
 "sha256": "9f2c…", "artifact_status": "valid", "limitations": []}
```

Field notes:
- `capability_links` are the static categories of the imported APIs this function calls, mapped through the static
  capability catalog.
- `capability_ids` are the static capabilities of the same artifact whose import or API evidence names one of those APIs.
- `xrefs_out` counts internal calls plus imported calls.
- `xrefs_in` is Ghidra's reference count to the entry point.
- `sha256` is the bytes the decompilation analysed and `artifact_status` the artifact's current status. Once the
  artifact is `changed`/`missing`, `limitations` starts with "The artifact is now <status>; this result describes the
  bytes registered as <sha256>." — the same marker as `GET /decompilations/:id` (which also carries `artifact_status`).
  The functions are still served, never as current.

`GET /artifacts/:id/functions/:function_id` adds `signature`, `pseudocode` (untrusted text or `null`),
`pseudocode_truncated`, `calls` / `called_by` (`[{id|null, name|null, address}]`, first 500), `strings` (referenced
strings, ≤ 32), `decompilation_id`, `status`, `sha256`, `artifact_status` and `limitations` (with the same first
limitation when the artifact changed).

### 1.4 Sharing functions as evidence

`POST /deep/functions/share` writes one `deep.functions` evidence row for exactly the named functions:
- Metadata comes from the list shape plus `signature`.
- Pseudocode is added only for functions named in `include_pseudocode`, which must be a subset of `function_ids`. Each
  is capped at 16,000 characters. `data.pseudocode_included` lists those functions, and `data.pseudocode_truncated`
  lists the ones that were cut.
- No approval is needed, because the evidence stays local.
- An `approval_id` is refused with 503: cloud transfer of code is disabled (§6).
- The share is audited (`investigation/deep.functions.share`, counts only).

### 1.5 References

```json
POST /references/register
{"path": "C:\\Refs\\app-1.2.3.4-x64.exe", "vendor": "Fixture Corp", "product": "Fixture App", "version": "1.2.3.4",
 "arch": "x64", "channel": "stable", "source_note": "copied from the vendor's installer by the user"}
→ 201
{"schema_version": 1, "id": "ref_…", "artifact_id": "art_…", "sha256": "…", "artifact_status": "valid",
 "display_name": "app-1.2.3.4-x64.exe",
 "provenance": {"vendor": "Fixture Corp", "product": "Fixture App", "version": "1.2.3.4", "arch": "x64", "channel": "stable",
                "source_note": "…", "retrieval": "manual", "asserted_by": "user", "sha256_verified": true,
                "registered_identity": {"sha256": "…", "size": 4096, "file_id": "…", "mtime_ns": 0}},
 "signature": {"status": "valid", "signer": "Fixture Corp", "...": "static signature observation"},
 "registered_at": "…Z", "limitations": ["Vendor, product, … are the user's assertions; …", "…"]}
```

Registration steps:
1. The file is registered with `ctx.artifacts.register`, which applies the foundation path rules and the SHA-256 identity.
2. It must be a PE file.
3. Its signature is observed with static analysis's `svc.signature.observe` (Get-AuthenticodeSignature).
4. The bytes are revalidated.

Other rules:
- `arch` must be one of `x86 x64 arm64 arm ia64 any unknown`.
- `channel` must be one of `stable lts esr beta preview dev nightly canary insider other unknown`.
- Registering the same file with the same provenance returns the existing reference and refreshes its signature.
- Official-source retrieval is **not implemented**. The `deep.reference_fetch` action is disabled, and
  `deep.reference_fetch` is reported unavailable.

### 1.6 Compare job and Comparison

Before submitting, both files must be `valid` and both must have a completed static result for their current bytes.
The job revalidates both files and reads both static results, plus the latest decompilations when they exist for the
same bytes. It then computes the comparison area by area. Cancellation keeps the areas already computed.

```json
{"schema_version": 1, "id": "cmp_…", "artifact_id": "art_…", "reference_id": "ref_…", "artifact_sha256": "…",
 "reference_sha256": "…", "status": "completed", "cached": false, "comparability": "high",
 "reasons": ["Same architecture, module type, product, version, linker version and subsystem."],
 "metrics": {
   "hashes": {"artifact_sha256": "…", "reference_sha256": "…", "identical": false, "artifact_size": 9216, "reference_size": 4608},
   "metadata": {"arch": {"artifact": "x64", "reference": "x64", "same": true}, "...": "pe_type machine subsystem is_dll dotnet linker_version os_version timestamp entry_section image_base characteristics dll_characteristics"},
   "sections": {"artifact_count": 4, "reference_count": 3, "added": [".xdat"], "removed": [], "changed": [{"name": ".rdata", "raw_size": [1536, 1024], "...": "..."}]},
   "imports": {"artifact_count": 15, "reference_count": 7, "added_count": 8, "removed_count": 0, "added": ["kernel32.dll!WriteProcessMemory", "…"], "removed": [], "truncated": false},
   "exports": {"artifact_count": 0, "reference_count": 0, "added": [], "removed": [], "truncated": false},
   "strings": {"artifact_count": 30, "reference_count": 22, "added_count": 9, "removed_count": 1, "common_count": 21,
               "added_notable": [{"kind": "url", "value": "http://update.example.invalid/stage2.bin"}],
               "new_indicators": [{"type": "url", "value": "http://update.example.invalid/stage2.bin"}]},
   "resources": {"artifact_types": ["version"], "reference_types": ["version"], "added_types": [], "removed_types": [],
                 "count": [1, 1], "total_size": [700, 700], "version_info_changed": {}, "overlay_size": [0, 0], "tls_callbacks": [null, null]},
   "capabilities": {"artifact_count": 4, "reference_count": 0, "added": [{"category": "injection", "name": "…", "basis": "imported"}], "removed": []},
   "signature": {"artifact": {"status": "unsigned", "signer": null, "signature_type": "none", "timestamped": false},
                 "reference": {"status": "valid", "signer": "Fixture Corp", "signature_type": "authenticode", "timestamped": false}, "same": false},
   "functions": {"status": "compared", "matched": 4, "artifact_total": 6, "reference_total": 4, "denominator": 6, "similarity": 0.6667,
                 "identical": 2, "changed_count": 2, "changed": [{"name": "entry", "artifact_id": "fn_…", "reference_id": "fn_…", "size": [32, 32]}],
                 "artifact_only": 2, "reference_only": 0, "new_functions_with_capabilities": 2,
                 "matching": "Thunks and external stubs are excluded. …", "denominator_definition": "union of both function sets: …"}},
 "security_relevant_changes": [
   {"kind": "new_import", "category": "injection", "description": "The artifact imports 3 injection API(s) the reference does not.",
    "evidence": [{"type": "import", "value": "KERNEL32.dll!CreateRemoteThread"}]},
   {"kind": "new_high_entropy_section", "category": null, "description": "The artifact has an extra section '.xdat' with high entropy (7.95) that the reference lacks.",
    "evidence": [{"type": "section", "value": ".xdat"}]}],
 "inputs": {"artifact": {"artifact_id": "art_…", "sha256": "…", "static_id": "sta_…", "static_result_id": "sres_…", "static_status": "completed",
                         "decompilation_id": null, "decompilation_status": null}, "reference": {"...": "..."}},
 "error": null, "evidence_refs": [], "investigation_id": null, "job_id": "job_…", "limitations": ["…"],
 "provenance": {"source": "sentinel.deep", "tool": "sentinel.deep", "tool_version": "1", "collected_at": "…Z"}, "created_at": "…Z"}
```

**Comparability** starts at `high` and is capped by each finding. Every cap adds a reason:

| Finding | Cap |
|---|---|
| identical SHA-256 | `high` (short-circuits every other check) |
| either file not parsed as PE | `none` |
| DLL vs EXE | `none` |
| architecture differs, or the reference parses as a different architecture than declared | `low` |
| native vs .NET | `low` |
| product names differ | `low` |
| file/product versions differ (resource vs resource, or vs declared version) | `low` |
| linker (compiler toolchain) version differs | `low` |
| subsystem differs | `low` |
| artifact has no version resource | `medium` |
| reference version resource differs from its declared version | `medium` |
| reference channel is non-stable (`beta`, `nightly`, …) or `unknown` | `medium` |
| either static result is `partial` | `medium` |

**Function similarity** is computed only when both files have a decompilation of their current bytes. Otherwise
`functions.status` is `"unavailable"` with a `reason`, and `similarity` is `null`.
- Matching excludes thunks. Functions are paired one-to-one by name when Ghidra has a real name (not `FUN_…`, `SUB_…` or
  `thunk_FUN_…`). Otherwise they are paired by a structural key: body size, the sorted imported APIs called, the number
  of calls and the referenced strings.
- `denominator = artifact_total + reference_total − matched`, which is the union of both function sets.
- `similarity = matched / denominator` (a Jaccard index).
- `identical` counts matched pairs with the same size, imports, call count and strings.
- **Similarity is not a probability of maliciousness.** It only measures how much of the code has a counterpart.

`security_relevant_changes[].kind` takes one of these values:
- `new_import`: per category, for injection, credential_access, network, keyboard_monitoring, screen_capture, privilege,
  persistence, process_creation and cryptography.
- `new_capability`: a static capability in a category the reference lacks.
- `new_high_entropy_section`: an added section with entropy ≥ 7.0.
- `section_entropy_increase`
- `section_writable_executable`
- `entry_point_section_changed`
- `new_network_indicator`
- `signature_difference`
- `manifest_elevation_changed`
- `overlay_added`
- `tls_callbacks_added`
- `function_capability_change`
- `new_function_with_capability`

Entries are sorted security categories first, and the list is descriptive only. There is no verdict, no score, and no
patch or bypass content.

Comparison `status` takes one of these values:
- `completed` (cached)
- `partial`: a static result or a decompilation is partial or truncated; the job ends as `partial`.
- `cancelled`: the areas computed so far are kept.
- `blocked`: an identity changed (`artifact_changed`); `comparability` is `null`.
- `failed`

## 2. Evidence (LEDGER §6)

All evidence rows use `trust_class: "machine_observation"` and `source: "sentinel.deep"`.

| kind | when | `data` |
|---|---|---|
| `deep.functions` | decompile with `investigation_id` | `{decompilation_id, artifact_id, sha256, status, tool, function_count, thunk_count, truncated, capability_linked_functions: [{id, name, address, capability_links}] ≤ 50, pseudocode_included: []}` (**no pseudocode**) |
| `deep.functions` | `POST /deep/functions/share` | `{decompilation_id, artifact_id, sha256, status, tool, functions: [function metadata (+ pseudocode only if named)], pseudocode_included, pseudocode_truncated}` |
| `deep.comparison` | compare with `investigation_id` (`completed`/`partial`) | `{comparison_id, artifact_id, reference_id, artifact_sha256, reference_sha256, status, comparability, reasons, reference_provenance, metrics: {counts, function similarity, signature same, string counts}, security_relevant_changes ≤ 100}` |

`Analysis` rows are written as well:
- `deep.decompile`, with `tool: "ghidra"` and `config_digest` set to the cache key.
- `deep.comparison`, with `tool: "sentinel.deep"`.

## 3. Python interfaces

`ctx.services["deep"]` is a dict holding:
- `decompiler` (`Decompiler`): `get(id)`, `functions(aid, limit=, offset=, q=, capability=)`, `function(aid, fid)`,
  `latest_with_data(aid)` (row), `all_functions(data_id)`, `share(body)`.
- `references` (`References`): `register(body)`, `get(id)`, `row(id)`, `list(limit=, offset=)`.
- `comparer` (`Comparer`): `get(id)`, `list(...)`.
- `tool` (`GhidraTool`): `item()`, `configure(id, path)`, `verify()` (re-hash, or raise `feature_unavailable`),
  `argv(...)`, `run(...)`. The test seam is `tool.runner`, which defaults to static's `run_bounded`.

Pure helpers:
- `sentinel.deep.compare.comparability(a, r, prov)` and the `diff_*` functions.
- `sentinel.deep.ghidra.parse_export(path, max_bytes=, max_functions=, max_chars=)`.
- `sentinel.deep.decompile.api_categories(dll, name)`.

## 4. Ghidra integration

**Configuration.** `path` is the install directory or `<install>\support\analyzeHeadless.bat`. It must:
- pass foundation `check_path`;
- contain only `[A-Za-z0-9 _.\-\\]` after the drive, because it ends up on a batch-file command line that `cmd.exe`
  re-parses;
- be a real directory (no links, junctions or 8.3 aliases) holding `support\analyzeHeadless.bat`, `support\launch.bat`
  and `Ghidra\application.properties`, with `application.name=Ghidra` and a numeric `application.version`.

Pinning:
- These files are pinned by SHA-256 and size: `analyzeHeadless.bat`, `launch.bat`, `application.properties`, and,
  when present, `support\launch.properties`, `support\LaunchSupport.jar` and
  `Ghidra\Framework\Utility\lib\Utility.jar`.
- An absent optional file is pinned as absent, so a newly appearing `launch.properties` (JVM options) counts as a change.
- No pinned file may be a registered artifact.
- Before every run, the whole pin set is re-hashed. Any difference sets `status: "changed"`, records the audit event
  `execution/deep.tool.changed` and blocks the job with `feature_unavailable`. Ghidra is not started.

`details.errors[0].code` values: `invalid_path, device_path, unc_path, not_absolute, alternate_data_stream,
ambiguous_path, unsafe_path_characters, unexpected_layout, missing, link, not_directory, not_regular_file, unreadable,
too_large, not_ghidra, tool_is_artifact`.

**Run.** These steps happen once per job:
1. `ctx.artifacts.read_verified` returns the registered bytes, which must hash to the registered SHA-256.
2. The bytes are written to `<data_dir>\deep_tmp\ghidra-XXXX\in\sample.bin` and re-hashed.
3. `ghidra_scripts\SentinelExport.java` is copied next to it.
4. Ghidra runs with this fixed command line. `argv[0]` is always the pinned `analyzeHeadless.bat`, and the sample copy
   appears only as the `-import` value:

```
<install>\support\analyzeHeadless.bat <work>\project sentinel -import <work>\in\sample.bin -loader PeLoader
  -scriptPath <work>\scripts -postScript SentinelExport.java <work>\out\functions.jsonl <max_functions>
  <max_pseudocode_functions> <max_pseudocode_chars> 30 -deleteProject -analysisTimeoutPerFile <2/3 of timeout>
  -max-cpu 2 -log <work>\logs\application.log -scriptlog <work>\logs\script.log
```

Every argument is generated by Sentinel and checked against `[A-Za-z0-9 _.\-\\:]`, so no sample-controlled text
reaches the command line. The process runs through `run_bounded` with these limits:
- `shell=False` and `CREATE_NO_WINDOW`;
- below-normal priority;
- a kill-on-close job object with a per-process memory cap (`deep.ghidra_memory_mb`) and UI restrictions;
- multiple processes allowed (cmd → java);
- wall clock `deep.ghidra_timeout_s`;
- a 4 MiB console cap;
- cooperative cancellation through `job.check`;
- a minimal environment: system `PATH`, private `TEMP`, and `JAVA_HOME` only when it is a safe local path.

After the run, the export is parsed and the working copy is re-hashed. The private work directory (copy, project,
output and logs) is then deleted, and the registered file is revalidated. A changed copy or a changed file discards
the results.

**Export format.** The export is JSON lines:
- `{"type":"header","format":"sentinel-ghidra-export","version":1,"ghidra_version","program":{…}}`
- `{"type":"function","address","name","size","is_thunk","signature","xrefs_in","calls":[addr],"called_by":[addr],"imports":[{dll,name}],"strings":[…]}`
- `{"type":"pseudocode","address","text","truncated"}`
- `{"type":"end","functions","pseudocode","truncated"}`

A missing `end` record means the run was partial. The parser treats everything as untrusted:
- a wrong header means nothing is trusted;
- addresses must be hex;
- names, strings and pseudocode lines are escaped (control, bidi and zero-width characters);
- the parser enforces caps on functions, edges (2000), imports (500), strings (32 × 256 characters), pseudocode
  characters and file bytes;
- malformed lines are counted and listed in `limitations`;
- a final line cut mid-write is ignored.

**Pseudocode selection.** Pseudocode is produced for at most `deep.max_pseudocode_functions` non-thunk functions,
choosing those that call the most imported APIs first, with a 30-second per-function decompiler timeout.

**Cache.** The key is the digest of these values. Only `completed` runs are reused, and a cache hit still revalidates
the file:
- the sample SHA-256;
- the Ghidra version;
- the pin digest;
- the script's SHA-256;
- the export format version;
- the decompile timeout;
- the effective limits (`max_functions`, `max_pseudocode_functions`, `max_pseudocode_chars`).

The comparison cache key is the digest of these values; only `completed` comparisons are reused:
- both SHA-256 values;
- both static result IDs (which embed the static tool and settings versions);
- both signature status/signer values;
- both decompilations (data id, cache key, status);
- the reference provenance digest;
- the comparison algorithm version.

**Not verified against a real Ghidra.** Ghidra is not installed here, so every test mocks the runner and feeds canned
export output. The command-line flags follow Ghidra's `analyzeHeadless` documentation (`-import`, `-loader`,
`-scriptPath`, `-postScript` with arguments, `-deleteProject`, `-analysisTimeoutPerFile`, `-max-cpu`, `-log`,
`-scriptlog`). `SentinelExport.java` was written against the Ghidra 10/11 FlatProgramAPI and DecompInterface, and it
has not been compiled here. A run whose output is unusable fails with `tool_output_invalid` and never produces
findings.

## 5. Settings (`owner: deep`)

| key | default | range | effect |
|---|---|---|---|
| `deep.ghidra_timeout_s` | 1800 | 60–14400 | Ghidra wall clock (job timeout = this + 300 s) |
| `deep.ghidra_memory_mb` | 8192 | 1024–65536 | per-process job-object memory cap |
| `deep.max_file_bytes` | 128 MiB | 1–512 MiB | largest artifact decompiled |
| `deep.max_functions` | 50000 | 100–200000 | functions exported (request `max_functions` can only lower it) |
| `deep.max_pseudocode_functions` | 200 | 0–5000 | functions decompiled to pseudocode |
| `deep.max_pseudocode_chars` | 30000 | 1000–200000 | pseudocode characters kept per function |
| `deep.max_output_bytes` | 256 MiB | 1–1024 MiB | export file bytes read |

## 6. Feature flags and gates

`GET /features` exposes these flags:
- `deep.tool.ghidra`
- `deep.decompile`: requires Ghidra available, the static package loaded and the action enabled.
- `deep.tool_containment`: whether job objects are available.
- `deep.references`: always available.
- `deep.reference_fetch`: unavailable, because it is not implemented.
- `deep.comparison`: requires the static package.
- `deep.function_similarity`
- `deep.dotnet`: unavailable, because no .NET adapter exists; managed code gets a limitation.
- `deep.code_transfer`: unavailable.

Gates that stay closed in this release:
- **Decompiled code never leaves the machine.**
  - Pseudocode is stored locally under `pseudocode`.
  - It is absent from evidence `data` unless the user names functions in `POST /deep/functions/share`.
  - The AI context builder drops every `deep.*` evidence row (`sentinel/ai/context.py` `EXCLUDED_PREFIXES`).
  - At init, the action `deep.code_transfer` is set disabled and has no binder, so no approval can be issued.
  - The share route refuses `approval_id`.
  - Enabling cloud transfer of code would need, all together: a binder over the exact selected function digest, an AI
    change to accept `deep.functions` evidence that carries `pseudocode_included`, and tests on both sides.
- **No reference downloads.** `deep.reference_fetch` is disabled. Sentinel performs no official-source retrieval, runs no
  installer and fetches no extracted URL.
- **No sample execution.** Only the pinned Ghidra launcher runs, on a verified copy, as a data argument.
