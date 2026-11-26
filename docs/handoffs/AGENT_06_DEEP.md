# Agent 6: Deep analysis handoff

- Branch: `agent/06-deep`
- Worktree: `C:/Users/user/sentinel-wt/a06`
- Base: `50d574f` (`main`, after the static merge)
- Interface doc: `docs/api/deep.md`

## Scope completed

### Ghidra headless adapter (`ghidra.py`, `ghidra_scripts/SentinelExport.java`)

**Configuration.** `POST /deep/tools/ghidra/config {path}` accepts the install directory or
`support\analyzeHeadless.bat`.
- The path is checked with foundation `check_path`, a batch-safe character set, a no-link/junction/8.3 real-path check
  and a required layout.
- The version is read from `Ghidra\application.properties` as a file; nothing is executed to probe it.
- The launcher chain is pinned by SHA-256 and size. Optional files are pinned as absent, so a newly added
  `launch.properties` counts as a change.
- The pins are re-hashed before every run. A change blocks the job with `feature_unavailable`, sets the tool to
  `status: changed` and records the audit event `execution/deep.tool.changed`.
- No pinned file may be a registered artifact.
- `POST /deep/tools/ghidra/test` repeats the pin check and the properties read; it executes nothing.

**Run.** Each job works in its own private directory, `<data_dir>\deep_tmp\ghidra-*`:
1. Ghidra receives a verified copy of the registered bytes (`read_verified`, re-hashed after writing) as the
   `-import` data argument.
2. The command line is fixed, with a separate temporary project per job, `-deleteProject`, `-analysisTimeoutPerFile`
   and `-max-cpu 2`.
3. The post-script is Sentinel's own read-only `SentinelExport.java`. It exports functions, call edges, imported-API
   calls and referenced strings, plus pseudocode for a bounded selection, as JSON lines with an end marker.
4. The process runs through static's `run_bounded`: `shell=False`, no window, a kill-on-close job object, a memory cap,
   UI restrictions, a timeout, a console cap, cancellation through `job.check`, and a minimal environment.
5. After the run, the copy is re-hashed, the registered file is revalidated and the work directory is deleted.

**Export parser.** The parser treats the export as untrusted:
- An unexpected header means nothing in the file is trusted.
- Every field is validated and capped.
- Text is escaped (control, bidi and zero-width characters).
- Malformed lines are counted.
- A missing end record, or a final line cut mid-write, makes the run `partial`.

### Function storage and search (`decompile.py`)

- **Stored data.** Per run: functions (address, name, size, thunk flag, signature, xrefs in/out, calls, callers,
  imported APIs, referenced strings), capability links and pseudocode. Pseudocode is untrusted text in the `pseudocode`
  column.
- **Capability links.** Each imported API a function calls is mapped to static's capability catalog categories and to
  the matching static capability IDs of the same artifact.
- **Search.** Paginated, by name, address or imported API, with a capability-category filter. Function detail resolves
  call and caller names.
- **Cache key.** SHA-256, Ghidra version, pin digest, script SHA-256, export format and the effective limits. Only
  `completed` runs are cached, and a cache hit still revalidates the file.
- **Run statuses:**
  - `partial`: the export was cut short, Ghidra timed out, or an output cap was hit. Functions are kept.
  - `cancelled`: functions exported so far are kept, but only if both identities still verify.
  - `blocked`: the tool changed or the artifact changed.
  - `failed`: bad output, a tampered copy or a start failure.
- **.NET.** .NET assemblies get an explicit limitation; there is no .NET adapter, so `deep.dotnet` is reported
  unavailable.

### Exact-scope sharing (`POST /deep/functions/share`)

- The share writes a `deep.functions` evidence row for exactly the named functions, with metadata only.
- Pseudocode is included only for functions named in `include_pseudocode`, which must be a subset of the selection.
  The limit is 10 functions at 16,000 characters each, and the row records `pseudocode_included`.
- An `approval_id` is refused with 503: cloud code transfer is disabled.
- The decompile job's own `deep.functions` summary evidence never contains pseudocode.

### References (`references.py`)

- `POST /references/register` registers the file through `ctx.artifacts.register` and requires a PE file.
- Provenance fields are recorded as user assertions with `retrieval: "manual"`.
- The signature is observed through `ctx.services["staticanalysis"].signature.observe`, and the bytes are revalidated
  afterwards.
- `GET /references` and `GET /references/:id` read references back.
- Official-source retrieval is not implemented and is reported unavailable.

### Comparison (`compare.py`)

`POST /analysis/compare` runs a heavy job. Both files need completed static results; otherwise the route returns 409
with `static_analysis_required` and lists which file is missing.

- **Areas compared:** hashes, PE metadata, sections, imports, exports, strings and new network indicators, resources
  (types, version info, manifest elevation, overlay, TLS), static capabilities, and signature.
- **Function similarity** runs when both files have a decompilation of their current bytes:
  - one-to-one matching by real name or by a structural key;
  - `denominator = artifact_total + reference_total − matched` (the union);
  - `similarity` = Jaccard index;
  - documented in every result as not a maliciousness probability.
- **Comparability** is rated `high`, `medium`, `low` or `none`, with reasons. These lower it:
  - architecture, module type, .NET versus native, product or version mismatch;
  - linker (compiler) version mismatch;
  - subsystem mismatch;
  - a non-stable or unknown channel;
  - a partial input.
- **Security-relevant changes** are descriptive only:
  - new imports in injection, credential, network and the other categories;
  - new or raised high-entropy sections, W+X sections, entry-point section moves;
  - new network indicators, signature differences, manifest elevation;
  - added overlay and TLS callbacks;
  - new capabilities, and functions gaining capabilities.
- **Cache key:** both hashes, both static result IDs, both signatures, both decompilations, the provenance digest and
  the algorithm version. `partial`, `cancelled` and `blocked` comparisons are stored and marked, never reused.
- **Evidence:** a `deep.comparison` row when the comparison is linked to an investigation, plus an Analysis row. No
  verdicts are made.

### Feature flags

- `deep.tool.ghidra`
- `deep.decompile`
- `deep.tool_containment`
- `deep.references`
- `deep.reference_fetch`: false
- `deep.comparison`
- `deep.function_similarity`
- `deep.dotnet`: false
- `deep.code_transfer`: false

## Files

All added files are owned by Agent 6:
- `sentinel/deep/__init__.py`
- `sentinel/deep/migrations.py`
- `sentinel/deep/ghidra.py`
- `sentinel/deep/decompile.py`
- `sentinel/deep/references.py`
- `sentinel/deep/compare.py`
- `sentinel/deep/ghidra_scripts/SentinelExport.java`
- `tests/deep/__init__.py`
- `tests/deep/helpers.py`
- `tests/deep/test_ghidra_tool.py`
- `tests/deep/test_decompile.py`
- `tests/deep/test_compare.py`
- `docs/api/deep.md`
- `docs/handoffs/AGENT_06_DEEP.md`

These were not modified:
- `sentinel/staticanalysis/**`
- foundation
- `sentinel/app.py`
- `server.py`
- `tests/support/**`
- `tests/integration/**`
- UI

## Interfaces and migrations

- Migration `500 deep_core` creates `deep_tools`, `deep_decompilations`, `deep_functions`, `deep_references` and
  `deep_comparisons`. Foreign keys point only to foundation `artifacts` and `investigations`, or to this package's own
  tables.
- Routes follow LEDGER §8b, with additive fields:
  - `GET /deep/tools`, `GET /deep/tools/:id`, `POST /deep/tools/:id/config`, `POST /deep/tools/:id/test`
  - `POST /analysis/decompile`
  - `GET /artifacts/:id/functions`, `GET /artifacts/:id/functions/:function_id`
  - `POST /deep/functions/share`
  - `POST /references/register`, `GET /references`
  - `POST /analysis/compare`, `GET /comparisons/:id`
- Additive routes not in the ledger: `GET /decompilations/:id`, `GET /references/:id`, `GET /comparisons`.
- Additive request fields not in the ledger:
  - `include_pseudocode` on share: without it, sharing is metadata-only.
  - `capability` filter on the functions list.
- Job types: `deep.decompile` (heavy), `deep.compare` (heavy), `deep.tool_test` (light).
- Settings, owner `deep`: `deep.ghidra_timeout_s`, `deep.ghidra_memory_mb`, `deep.max_file_bytes`,
  `deep.max_functions`, `deep.max_pseudocode_functions`, `deep.max_pseudocode_chars`, `deep.max_output_bytes`.
- Actions: `deep.decompile` gates decompilation. At `init` the package calls `ctx.policy.set_enabled(..., False)` on
  `deep.code_transfer` and `deep.reference_fetch`, with reasons, and registers no binders for them.
- Reused from static by import:
  - `staticanalysis.runner.run_bounded`, `child_env`, `containment_feature`
  - `peparse.sanitize`
  - `capabilities.CATALOG`, `normalize_api`, `WS2_ORDINALS`, `CATEGORIES`
  - `StaticService.latest`, `imports`, `strings`, `capabilities` and `signature.observe`
- Pseudocode is stored under the key `pseudocode`.

## Tests and results

The tests use two synthetic PE builds generated with static's `tests/staticanalysis/pegen.py`. They differ in
controlled ways: added injection, credential and network imports, a high-entropy `.xdat` section and a new URL. Other
variants cover x86, DLL, a different version and a different linker. Ghidra output is canned JSON lines fed through a
mocked runner.

- `test_ghidra_tool.py` (11 tests):
  - unconfigured tool reports `feature_unavailable`;
  - configuration reads the version without executing anything (a Popen spy sees no calls);
  - 14 invalid-path cases, including `&` and `%` injection;
  - a tool file that is also an artifact is rejected;
  - **tool path pinning**: a same-size content change blocks the job before the runner is called, a size change is
    caught at submit, and a newly added `launch.properties` is detected;
  - argv template and unsafe work-directory refusal;
  - the export script is read-only;
  - the parser handles hostile records, wrong headers and cut output.
- `test_decompile.py` (12 tests):
  - **no sample execution**: `argv[0]` is the pinned launcher, the registered path never appears, the verified copy
    appears exactly once as the `-import` value, Popen is never called and the work directory is removed;
  - storage, search, capability filter, detail and cache, including a settings change invalidating the cache;
  - **partial analysis**: not cached;
  - timeout and garbage output;
  - **cancellation**: partial output kept, cleanup done;
  - **identity mutation**: during the run and before it, both ending `artifact_changed`;
  - a tampered working copy;
  - preconditions: missing static analysis, unsupported format, disabled action;
  - .NET limitation;
  - **raw code transfer denial**: no pseudocode in evidence or in the AI context by default; share is metadata-only
    unless functions are named, is subset-checked, and the marker appears exactly once in evidence; the
    `deep.code_transfer` approval returns 503 and `approval_id` is refused; no outbound traffic.
- `test_compare.py` (14 tests):
  - registration provenance and signature, plus validation;
  - **missing reference** returns 404; missing reference static analysis returns 409 and lists the missing file;
  - controlled differences produce the expected security changes, a deep.comparison evidence row with no verdict, and
    a cached second run;
  - function similarity uses the explicit denominator (matched 4, totals 6 and 4, denominator 6, similarity 0.6667);
  - **architecture mismatch** gives `low`; **version mismatch** gives `low`; DLL versus EXE gives `none` and a beta
    channel adds a reason; linker mismatch gives `low`; identical files give `high`;
  - a partial decompilation makes the comparison `partial`, and it is not cached;
  - cancellation keeps the areas already computed;
  - identity mutation gives `blocked` / `artifact_changed`;
  - deep composes with `DEFAULT_PACKAGES`: 15 deep routes, all return 401 without a token.

Commands, run from the worktree root:
- `python -m unittest tests.deep.test_ghidra_tool tests.deep.test_decompile tests.deep.test_compare -v`: 37 tests, OK.
- `python -m unittest discover -s tests -t . -v`: **372 tests, OK**. Three consecutive full runs passed after the last
  change.

## Integration steps for the lead

1. Append `"sentinel.deep"` to `DEFAULT_PACKAGES` in `sentinel/app.py` **after** `"sentinel.staticanalysis"`. Deep uses
   `ctx.services["staticanalysis"]` lazily and reports unavailable if static is missing. `PACKAGE_RANGES` already has
   `(500, 599)`.
2. No `server.py` change is needed.
3. Ledger notes to record:
   - the additive routes and fields listed above;
   - `deep.code_transfer` and `deep.reference_fetch` are disabled at init by the deep package;
   - pseudocode lives under `pseudocode`.
4. Frontend (Agent 8):
   - Treat `pseudocode` as plain text: render it in `<pre>`, never as HTML.
   - Show `comparability` and `reasons` next to similarity, together with `functions.denominator_definition`.
   - Sharing pseudocode must be an explicit per-function choice (`include_pseudocode`).

## Unresolved questions and notes

- **Existing flake in `tests/integration/test_composition.py`, lead-owned.** In
  `test_unauthenticated_requests_rejected_on_every_feature_route`, the foundation replies 401 before reading a POST
  body. On Windows, closing a socket that still has an unread `{}` body can reset the connection, which causes an
  intermittent `ConnectionAbortedError`. I saw this traceback in that test during one full run on this branch; that
  test does not load deep. Separately, one of two full runs on the stashed, unmodified tree ended with
  `FAILED (errors=2)`, but I did not capture which tests failed. My own composition test avoids the race by sending no
  body. Possible fixes are to drain small bodies before an early error reply in `foundation/http.py`, or to send
  `None` bodies in that test.
- Ghidra is not installed here, so the command-line flags and `SentinelExport.java` are unverified against a real
  binary.
  - The script was written against the Ghidra 10/11 API and has not been compiled. If Ghidra's script compiler rejects
    it, the job fails with `tool_output_invalid`; it never produces fake findings.
  - First real-world check: configure Ghidra, run `/analysis/decompile` on a small signed system DLL copy, and confirm
    the export header and end record.
- `analyzeHeadless.bat` starts `cmd.exe` and Java, so the job object is multi-process with no single-process limit. The
  memory cap applies per process. Java's location comes from Ghidra's launcher (user `JAVA_HOME` is passed through only
  when it is a batch-safe path).
- Only the launcher chain is pinned. Ghidra's other jars, the JDK and installed extensions are trusted as installed.
  Pinning the entire tree on every run was judged too slow for a 1 GB install.
- Function matching is heuristic. Name matching relies on Ghidra labels, and a stripped binary falls back to the
  structural key, which compiler changes break. That is why comparability reasons, not similarity, carry the weight.

## Security implications

- **No sample execution.** The sample is never `argv[0]`. Ghidra reads a verified private copy. The registered file is
  verified before the run (`read_verified`) and after it (`revalidate`), and the copy is re-hashed. Any mismatch
  discards the results.
- **Batch-file injection.** Every command-line element is generated by Sentinel and checked against
  `[A-Za-z0-9 _.\-\\:]`. The install path and the data directory must pass the same check, otherwise the run is refused.
- **Tool tampering.** The launcher chain is re-hashed on every run, and a change blocks the run.
- **Untrusted output.** Ghidra output is parsed defensively, escaped and capped. Pseudocode is served only by the
  single-function detail route, and the UI must render it as text.
- **Code transfer.**
  - Decompiled code never leaves the machine.
  - The share route stores pseudocode in local evidence only when the user names functions.
  - The AI context builder excludes `deep.*` evidence.
  - `deep.code_transfer` is disabled and has no binder.
- **No network.** The package sends no outbound traffic; tests assert no transport, resolver or outbound audit events.
- **No patch or bypass content.** Output is descriptive differences only, with no verdicts and no instructions.

## What remains gated

- **Cloud or AI transfer of decompiled code.** This would need a `deep.code_transfer` binder over the exact selected
  function digest, an AI context change to accept such evidence with preview and consent, and tests on both sides.
- **Official-source reference retrieval** (`deep.reference_fetch`). This would need an allowlisted vendor-source
  design, checksum and signature verification, and approval. No installer would be run.
- **A .NET decompiler adapter** (`deep.dotnet`). Not implemented.
- **Real Ghidra validation** of the command-line flags and the export script on a machine with Ghidra installed.
