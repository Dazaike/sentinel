# Agent 4 — Static analysis handoff

Branch `agent/04-static`, worktree `C:/Users/user/sentinel-wt/a04`, base = Wave 1 base (`53b9587`).
Interface doc: `docs/api/static.md`.

## Scope completed

- Pure-stdlib, bounds-checked PE32/PE32+ parser (`peparse.py`): DOS/COFF/optional headers, machine/arch, timestamp,
  subsystem, DLL flag, characteristics, entry point (+ section), image base, sections (entropy, characteristics), imports
  (incl. ordinals and delay-load), exports (+ forwarders), resources (types, counts, VERSIONINFO strings, manifest
  execution level/uiAccess/autoElevate), overlay (certificate bytes separated), certificate table location, TLS callbacks,
  CodeView PDB path, .NET flag, header anomalies; ASCII/UTF-16LE strings; file/section/overlay entropy. Every count/offset
  is capped (`LIMITS`); hostile headers produce `anomalies` or typed errors (`truncated`, `bad_dos_header`,
  `bad_pe_signature`, `bad_optional_header`, `unsupported_pe`, `not_pe`, `parser_error`).
- Isolated worker (`worker.py`): `[sys.executable, "-I", "-S", "-B", <abs worker.py>]`, bytes via stdin (never a path),
  JSON via stdout; parent (`workerio.py`) validates every field against fixed schemas, re-sanitizes text, maps failures to
  `worker_timeout | worker_output_limit | worker_memory | worker_failed | worker_invalid_output`.
- Bounded runner (`runner.py`): fixed argv lists only, `shell=False`, `CREATE_NO_WINDOW`, below-normal priority, created
  suspended → kill-on-close Windows job object (per-process memory cap, single-process limit, UI restrictions) → resumed;
  stdout cap with kill, stderr tail cap, timeout, cooperative cancellation (`job.check`), minimal child environment.
  Tested for real: memory cap, process-count cap, timeout, output cap.
- Authenticode (`signature.py` + `authenticode.ps1`): absolute `powershell.exe` path, fixed `-File` script, path passed
  base64-encoded and used only with `-LiteralPath`; maps to `valid|invalid|unsigned|unverified|error`, reports
  catalog vs embedded signature, signer/timestamper certificate summary and limitations (signature ≠ safety,
  revocation/offline, catalog-signed). Re-verifies the file bytes after the check. One real PowerShell test on an
  unsigned synthetic PE.
- String classification (`classify.py`): url/ip/domain/path/registry/plain; deduplicated network indicators (url, ip with
  scope, domain), never contacted.
- Capabilities (`capabilities.py`): injection, keyboard monitoring, screen capture, cryptography, persistence, network,
  credential access, process creation, privilege — basis `imported` (import table, incl. ws2_32 ordinals), `referenced`
  (API names/telling strings not imported), `inferred` (combinations, manifest, capa rule matches); never `observed`.
  Non-operational descriptions. Packing heuristics (packer section names, high-entropy executable sections, W+X, empty
  executable sections, tiny dynamic-loading import tables, high-entropy overlay, DIE packer detections) → `suspected` +
  reasons + "not a verdict" limitation.
- Optional tools (`tools.py`): capa, FLOSS, Detect It Easy (diec), YARA. Config via `POST /tools/:id/config` (validated
  local `.exe`, tool-name prefix, PE check, not an artifact, SHA-256/size/mtime pinned and re-hashed before each run;
  YARA rules only from a validated local directory, digest-pinned). Version probe job, fixed templates, private temp dir,
  timeouts, output caps, 4 GiB job-object cap, audit of every run. Unconfigured → unavailable; the core runs without them.
- Service (`service.py`): `static.analyze` heavy job; verified bytes (`read_verified`) on cache miss, streamed
  `revalidate` on cache hit, after tools and after the signature check; cache by sha256 + parser version/limits +
  string settings + level + tool versions/hashes/rule digests (partial results are not cached; signatures always re-observed);
  persisted results (strings/imports in their own tables, paginated), runs (incl. failed/blocked), evidence
  (`static.summary`, `static.capabilities`, `static.signature`), Analysis rows, file-time based installation-time
  estimate with provenance and limitations.
- Routes (LEDGER §8 Static): `POST /analysis/static`, `GET /artifacts/:id/static|strings|imports|capabilities`,
  `GET /tools`, `GET /tools/:id`, `POST /tools/:id/config`, `POST /tools/:id/test`.

## Files

Added (all owned by Agent 4):
- `sentinel/staticanalysis/__init__.py`, `migrations.py`, `service.py`, `peparse.py`, `worker.py`, `workerio.py`,
  `runner.py`, `classify.py`, `capabilities.py`, `signature.py`, `authenticode.ps1`, `tools.py`
- `tests/staticanalysis/__init__.py`, `pegen.py` (synthetic PE generator), `helpers.py`, `test_peparse.py`,
  `test_runner_worker.py`, `test_classify_caps.py`, `test_signature.py`, `test_tools.py`, `test_api.py`
- `docs/api/static.md`, `docs/handoffs/AGENT_04_STATIC.md`

No foundation, `sentinel/app.py`, `server.py`, `tests/support/**`, `modules/**` or UI files were modified.

## Public interfaces and migrations

- Package exports `MIGRATIONS`, `init`, `register`, `features`.
- Migration `300 static_core`: tables `static_results`, `static_strings`, `static_imports`, `static_runs`, `static_tools`
  (FKs only to foundation `artifacts`/`investigations` and own tables).
- Settings: `static.max_file_bytes`, `static.worker_timeout_s`, `static.worker_memory_mb`, `static.strings_min_length`,
  `static.strings_max`, `static.tool_timeout_s` (owner `staticanalysis`).
- Job types: `static.analyze` (heavy), `static.tool_test` (light).
- Feature flags: `staticanalysis.pe`, `staticanalysis.worker_containment`, `staticanalysis.signature`,
  `staticanalysis.tool.{capa,floss,die,yara}`.
- Evidence kinds: `static.summary`, `static.capabilities`, `static.signature` (trust class `machine_observation`).
- Python: `ctx.services["staticanalysis"]` → `StaticService` (`latest`, `strings`, `imports`, `capabilities`, `tools`,
  `signature`); reusable `runner.run_bounded`, `runner.child_env`, `runner.JobObject`, `peparse.sanitize` (see API doc §3).
- Ledger §8 shapes: all frozen fields present; additions documented in `docs/api/static.md` (e.g. `pe.pe_type`, `pe.anomalies`,
  `file_times`, `indicators`, strings `length/truncated`, imports `delay_load`, capability `source`, tool `findings`).

## Tests

Command (from the worktree root): `python -m unittest discover -s tests -t . -v`

- Full suite: **Ran 206 tests — OK** (124 foundation/legacy + 82 static), ≈27 s.
- Static only: `python -m unittest discover -s tests/staticanalysis -t .` → **Ran 82 tests — OK** (≈11 s; includes a 5 s
  real worker-timeout test and one real `Get-AuthenticodeSignature` call on a synthetic unsigned PE).

Coverage of the acceptance list: synthetic PE32/PE32+ fixtures (generator with imports, delay imports, exports, strings,
resources, overlay, certificate); malformed headers; truncated files; huge declared section/export/data-directory counts and
section sizes; resource-tree loop; 300-iteration mutation fuzz; hostile strings/section names/version strings/cert subjects
(escaped, stored as data, not acted on); hostile file name; unsupported formats; unavailable/unconfigured/changed tools;
policy-disabled tools; worker timeout (mocked and real), crash, output limit (mocked and real), invalid worker JSON; tool
timeout/output limit/unparseable output; cache hit, settings-based invalidation and bytes-changed invalidation
(`artifact_changed`), change during the signature check; tool path injection attempts. A `Popen` spy proves the only process
started in a basic run is the fixed worker argv (the sample path appears in no argv) and that tools receive the sample only as
the last data argument; `FakeTransport`/`FakeResolver`/audit prove no outbound use; an AST/source scan proves the package has
no network imports, `subprocess` only in `runner.py`, `shell=` only `False`, and no `os.system/startfile/popen`,
`LoadLibrary`, `ShellExecute`, `eval`, `exec`.

## Integration steps for the lead

1. Append to `sentinel/app.py`: `DEFAULT_PACKAGES = (..., "sentinel.staticanalysis")` (range 300–399 already in
   `PACKAGE_RANGES`).
2. `.gitignore`: nothing needed (tool temp dirs live under `<data_dir>/static_tmp`, i.e. `results/`, and are deleted after
   each run).
3. Frontend (Agent 8): render every sample-derived string as text (never HTML/links); indicators are not clickable;
   show `signature.limitations`, `packing.limitations` and `file_times.install_time_estimate` with its confidence.

## Unresolved questions / proposals

- The task text named `sys.executable -I -m sentinel.staticanalysis.worker`; under `-I` the package is not importable
  (cwd/PYTHONPATH are dropped), so the worker is run as an absolute script path with `-I -S -B`. Same isolation, documented.
- `modules/sig.ps1` (legacy, list-file based) is not reused: it does not report `SignatureType`, StatusMessage or the
  timestamper. `authenticode.ps1` follows the same safe pattern (`-File`, `-LiteralPath`, path as data).
- Ledger §8 string `kind` has no value for FLOSS-recovered strings; they use the existing kinds plus `encoding:
  floss_decoded|floss_stack|floss_tight`.
- Static run `status` values (`completed|partial|malformed|unsupported|failed`) are not enumerated in the ledger; proposed
  for §8.

## Security implications

- The sample is never executed, loaded or passed to a shell; the parser sees only verified bytes over stdin inside a
  single-process, memory-capped, UI-restricted, kill-on-close job object at below-normal priority.
- The worker runs with the same user token (no AppContainer / low integrity / firewall isolation). Mitigation: no
  network/file/process code in the worker, isolated interpreter mode, minimal environment.
- Optional tools are third-party code the user chose to configure; they read the sample (FLOSS emulates code in its own
  emulator). They are hash-pinned, name-restricted (no interpreters/shells), run in a private temp dir with a minimal
  environment and a job object, and audited. Their output is untrusted and only parsed into bounded, sanitized fields.
- PowerShell runs with `-ExecutionPolicy Bypass` for its own bundled script only (process scope; no host setting changes),
  like the legacy `run_ps`.
- TOCTOU: tools and the signature check read the path, not the verified bytes; the file is re-hashed after each, and any
  change blocks the job (`artifact_changed`). A swap-and-restore inside that window cannot be excluded (documented).
- Raw strings stay in the local SQLite DB; evidence carries only summaries and ≤ 50 indicators; no paths in evidence.

## Not implemented

- Rich header, relocations, load-config/CFG, .NET metadata parsing, PE checksum verification, imphash, ELF/Mach-O parsing.
- Real-binary verification of capa/FLOSS/DIE/YARA flags and JSON layouts (no tools are installed here; flagged in the API doc).
- Low-integrity/AppContainer worker token.
