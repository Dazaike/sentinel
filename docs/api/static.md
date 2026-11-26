# Sentinel v1 static analysis — API and interfaces (Agent 4)

Package `sentinel.staticanalysis` (migrations 300–399). Non-executing analysis of a registered artifact: PE32/PE32+
headers, sections, imports/exports, resources, overlay, entropy, strings and network indicators, capability
classification, packing heuristics, Authenticode observation, and optional local tools (capa, FLOSS, Detect It Easy,
YARA). Nothing here executes, loads or contacts anything derived from the sample.

All routes are under `/api/v1`, use the foundation auth/Host/Origin checks, errors use the foundation envelope
(`{"error": {"code", "message", "request_id", "details"}}`), lists use `{"items", "page": {"limit", "offset", "total"}}`
with `?limit=` (1–200, default 50) and `?offset=`. Shapes extend LEDGER §8 "Static (Agent 4)"; every frozen field is
present, extra fields are additive. The fixture output below comes from the test generator
(`tests/staticanalysis/pegen.py`) — a harmless synthetic PE — with IDs shortened and the path replaced.

## 1. Routes

| Method & path | Body / query | Response |
|---|---|---|
| `POST /analysis/static` | `{artifact_id, level?: "basic"\|"advanced" (default basic), investigation_id?}` | 202 `{job, estimate}` (heavy pool, job type `static.analyze`) |
| `GET /artifacts/:id/static` | | latest static result for the artifact (any status) |
| `GET /artifacts/:id/strings` | `?offset&limit&q&kind&encoding` | paginated strings of the latest result that has data |
| `GET /artifacts/:id/imports` | `?offset&limit&q` | paginated imports |
| `GET /artifacts/:id/capabilities` | `?offset&limit&category&basis` | paginated capabilities |
| `GET /tools` | | items for `capa`, `floss`, `die`, `yara` |
| `GET /tools/:id` | | one tool item |
| `POST /tools/:id/config` | `{path: string\|null, rules_dir?: string\|null}` | tool item (`path: null` unconfigures) |
| `POST /tools/:id/test` | `{}` | 202 `{job}` (light pool, job type `static.tool_test`) |

Errors specific to these routes:

| Situation | Status / code |
|---|---|
| unknown artifact / investigation / tool, or no static result yet | 404 `not_found` |
| artifact status is not `valid` (changed/missing) at submit | 409 `artifact_changed` (`details.reason` = artifact status) |
| artifact larger than `static.max_file_bytes` | 413 `payload_too_large` (`details.size`, `details.max_bytes`) |
| bad body / query (`level`, unknown fields, `kind`, `category`, `basis`, `encoding`, `q` > 200 chars, `limit` > 200) | 422 `validation_failed` |
| tool test on an unconfigured tool, or action `static.tool_run` disabled | 503 `feature_unavailable` |
| tool config path rejected | 422 `validation_failed`, `details.errors[0].code` (see §4) |

### 1.1 `POST /analysis/static`

```json
{"artifact_id": "art_01a2151497159f0f", "level": "basic", "investigation_id": "inv_01a2151497184fe9"}
```
```json
{"job": {"schema_version": 1, "id": "job_01a21514971be6bd", "type": "static.analyze", "pool": "heavy", "state": "queued",
         "stage": null, "progress": null, "error": null, "result_refs": [], "investigation_id": "inv_01a2151497184fe9",
         "params": {"artifact_id": "art_01a2151497159f0f", "level": "basic", "investigation_id": "inv_01a2151497184fe9"},
         "timeout_s": 420.0, "created_at": "2026-11-25T23:40:00.667Z", "limitations": ["Progress is not measurable for this stage."], "...": "..."},
 "estimate": {"seconds": null, "bytes": 4096, "level": "basic", "tools": [], "cost": 0,
              "basis": "Duration depends on file size and the configured tools; it is not predicted."}}
```

Job stages: `verify` → `parse` (skipped on cache hit) → `tools` (advanced, measured progress 0..1) → `signature`.
Job outcome and `result`:

| Outcome | Job state | `job.error.code` |
|---|---|---|
| analysis stored (also for `unsupported` / `malformed` files) | `completed` | — |
| an optional tool failed or the signature check failed | `partial` | `partial` |
| file bytes no longer match the registered SHA-256 (before parse, after tools, after the signature check) | `blocked` | `artifact_changed` |
| worker exceeded time / output / memory, crashed, or returned invalid JSON | `failed` | `worker_timeout`, `worker_output_limit`, `worker_memory`, `worker_failed`, `worker_invalid_output` |
| `static.max_file_bytes` lowered after submit | `failed` | `payload_too_large` |

```json
{"static_id": "sta_01a215149750a8f1", "artifact_id": "art_01a2151497159f0f", "result_id": "sres_01a21514974fcfbf",
 "status": "completed", "cached": false, "evidence_refs": ["ev_01a2151497502dc1", "ev_01a215149751d9f6", "ev_01a215149751f83c"]}
```
`job.result_refs`: `[{"kind": "static", "id": "sta_…"}, {"kind": "analysis", "id": "an_…"}, {"kind": "evidence", "id": "ev_…"} ×3]`.
Failed/blocked runs are recorded too (`GET /artifacts/:id/static` then shows `status: "failed"` and `error`).

### 1.2 `GET /artifacts/:id/static`

`status`: `completed | partial | malformed | unsupported | failed`. `format`: `pe` or the artifact's format.
`pe` is `null` unless the file parsed as PE32/PE32+. `signature.status`: `valid | invalid | unsigned | unverified | error`
(`error` = unknown, never clean). `packing.suspected` is a heuristic, never a verdict. `tools` holds one entry per
optional tool considered (advanced level). `artifact_status` ≠ `valid` adds a first limitation saying the result describes
the previously registered bytes.

```json
{"schema_version": 1, "id": "sta_01a215149750a8f1", "artifact_id": "art_01a2151497159f0f",
 "sha256": "a152dcb1581d6725a3d6cffc8892bb8d4438c2ccb68a59d15b6b4ca7221416dd", "level": "basic", "status": "completed",
 "format": "pe", "artifact_status": "valid", "cached": false, "result_id": "sres_01a21514974fcfbf",
 "file": {"size": 4096, "entropy": 2.4051},
 "pe": {"pe_type": "PE32+", "machine": "AMD64", "machine_raw": 34404, "arch": "x64",
        "timestamp": "2023-09-12T06:06:56Z", "timestamp_raw": 1694498816, "subsystem": "windows_gui", "subsystem_raw": 2,
        "is_dll": false, "characteristics": ["executable_image", "large_address_aware"],
        "dll_characteristics": ["high_entropy_va", "dynamic_base", "nx_compat", "terminal_server_aware"],
        "entry_point": 4096, "entry_section": ".text", "image_base": "0x0000000140000000", "size_of_image": 16384,
        "size_of_headers": 1024, "checksum": 0, "linker_version": "14.0", "os_version": "6.0", "subsystem_version": "6.0",
        "section_count_declared": 3,
        "sections": [{"name": ".text", "virtual_address": 4096, "virtual_size": 16, "raw_offset": 1024, "raw_size": 512,
                      "entropy": 0.2112, "characteristics": ["code", "execute", "read"], "characteristics_raw": 1610612768},
                     {"name": ".rdata", "virtual_address": 8192, "virtual_size": 1324, "raw_offset": 1536, "raw_size": 1536,
                      "entropy": 3.8143, "characteristics": ["initialized_data", "read"], "characteristics_raw": 1073741888},
                     {"name": ".rsrc", "virtual_address": 12288, "virtual_size": 517, "raw_offset": 3072, "raw_size": 1024,
                      "entropy": 2.0173, "characteristics": ["initialized_data", "read"], "characteristics_raw": 1073741888}],
        "import_count": 22, "import_dll_count": 5, "imports_truncated": false,
        "export_count": 0, "export_count_declared": 0, "export_name": null, "exports": [], "exports_truncated": false,
        "resources": {"count": 2, "types": ["manifest", "version"], "by_type": {"manifest": 1, "version": 1}, "total_size": 357,
                      "version_info": {"CompanyName": "Fixture\\u202eexe.txt", "ProductName": "Fixture"},
                      "manifest": {"execution_level": "requireAdministrator", "ui_access": false, "auto_elevate": false}},
        "overlay_size": 0, "overlay": {"offset": null, "size": 0, "certificate_bytes": 0, "entropy": null},
        "tls": null, "dotnet": false, "certificate": null, "debug": {"pdb": null, "entries": 0}, "anomalies": []},
 "signature": {"status": "unsigned", "raw_status": "NotSigned", "status_message": "fixture", "signature_type": "none",
               "is_os_binary": false, "signer": null, "signer_certificate": null, "timestamped": false, "timestamper": null,
               "observed_at": "2026-11-25T23:40:00.719Z", "tool": "Get-AuthenticodeSignature",
               "limitations": ["A valid signature identifies who signed the file; it is not evidence that the file is safe.",
                               "Revocation and chain checks depend on Windows trust settings and on network or cached revocation data; offline checks can report a signature as unverified or rely on stale revocation lists.",
                               "No embedded signature and no matching catalog signature on this system were found.",
                               "Observed on the file path at a point in time, after Sentinel re-verified the file's bytes and while it held the file locked against writes, deletes and renames."]},
 "file_times": {"modified": "2026-11-25T23:40:00.601Z", "created": "2026-11-25T23:40:00.601Z",
                "install_time_estimate": {"value": "2026-11-25T23:40:00.601Z", "confidence": "low",
                                          "basis": "creation time of this file on the local NTFS volume",
                                          "provenance": {"source": "filesystem", "tool": "os.stat", "tool_version": null,
                                                         "collected_at": "2026-11-25T23:40:00.720Z"},
                                          "limitations": ["An estimate only: installers, archive extractors and copy tools may preserve, reset or set file times, and file times can be changed deliberately.",
                                                          "It is when this copy appeared on disk, not when the program first ran."]}},
 "packing": {"suspected": false, "confidence": "low", "reasons": [],
             "limitations": ["Packing heuristics are uncertain: compressed installers, self-extracting archives, .NET single-file apps and protected commercial software trigger them too. Packing is not a malicious verdict."]},
 "imports_summary": {"count": 22, "dll_count": 5, "truncated": false,
                     "dlls": [{"dll": "ADVAPI32.dll", "count": 5}, {"dll": "KERNEL32.dll", "count": 8}, {"dll": "USER32.dll", "count": 3},
                              {"dll": "WININET.dll", "count": 3}, {"dll": "WS2_32.dll", "count": 3}]},
 "strings_summary": {"stored": 46, "seen": 46, "truncated": false,
                     "by_kind": {"url": 1, "ip": 1, "domain": 1, "path": 1, "registry": 1, "plain": 41},
                     "by_encoding": {"ascii": 37, "utf16le": 9}, "min_length": 5, "max_kept": 20000},
 "indicators": [{"type": "url", "value": "http://malware.example.invalid/payload.exe", "count": 1, "first_offset": 2601},
                {"type": "ip", "value": "198.51.100.77", "count": 1, "first_offset": 2780, "scope": "private"},
                {"type": "domain", "value": "beacon.example.com", "count": 1, "first_offset": 2802}],
 "indicators_truncated": false, "capability_count": 11, "tools": [], "error": null,
 "evidence_refs": ["ev_01a2151497502dc1", "ev_01a215149751d9f6", "ev_01a215149751f83c"],
 "investigation_id": "inv_01a2151497184fe9", "job_id": "job_01a21514971be6bd",
 "limitations": ["Static analysis reads the file's bytes only; nothing was executed or loaded.",
                 "Strings are printable ASCII and UTF-16LE runs of at least 5 characters, at most 20000 per file, each cut at 1024 characters; raw strings stay in the local database.",
                 "Sample-controlled text (section and import names, strings, version information) is untrusted data and was escaped for display.",
                 "Extracted URLs, domains and IP addresses are indicators only; Sentinel never contacts them. IP-like version numbers and file names that look like domains can appear.",
                 "PE timestamps are set by the build tools and may be zero, forged or a reproducible-build hash; they are neither a build date nor an installation date.",
                 "Capabilities describe what the code can do according to static evidence; they are not a verdict and legitimate software shows most of them.",
                 "Static analysis never produces 'observed' capabilities; those require runtime evidence."],
 "provenance": {"source": "sentinel.static", "tool": "sentinel.staticanalysis", "tool_version": "1.0.0",
                "collected_at": "2026-11-25T23:40:00.700Z"},
 "analyzed_at": "2026-11-25T23:40:00.700Z", "created_at": "2026-11-25T23:40:00.721Z"}
```

Other `pe` fields: `tls: {present, callbacks: int|null}`, `certificate: {offset, size, in_file}` (Authenticode table location
only; verification is `signature`), `debug.pdb` (CodeView path as stored by the build — untrusted), `exports[]:
{name|null, ordinal, forwarder|null}` (first 2048), `overlay.certificate_bytes` (certificate bytes inside the overlay;
`overlay_size` excludes them), `anomalies[]` (header oddities found while parsing; at most 64).

Malformed / unsupported examples (job `completed`):

```json
{"status": "malformed", "format": "pe", "pe": null, "error": {"code": "bad_pe_signature", "message": "PE signature is missing"}, "...": "strings, indicators and file entropy are still present"}
{"status": "unsupported", "format": "unknown", "pe": null, "error": {"code": "unsupported_format", "message": "Only PE32/PE32+ images are parsed; strings, indicators and entropy were still extracted."}}
```
Parse error codes: `not_pe, truncated, bad_dos_header, bad_pe_signature, bad_optional_header, unsupported_pe` (NE/LE/LX/ROM),
`parser_error`.

Failed run (worker timeout): `{"status": "failed", "result_id": null, "pe": null, "error": {"code": "worker_timeout", "message": "the parser worker exceeded 120 s and was stopped"}, "signature": {"status": "error", ...}, "packing": {"suspected": null, ...}}`.

### 1.3 `GET /artifacts/:id/strings`

Query: `q` (case-insensitive substring, ≤ 200 chars, literal — no wildcards), `kind` ∈ `url ip domain path registry plain`,
`encoding` ∈ `ascii utf16le floss_decoded floss_stack floss_tight`. Values are printable ASCII (FLOSS strings are escaped
with `\xNN`/`\uNNNN` for control/bidi characters). `offset` is the file offset (`null` for FLOSS-recovered strings);
`length` is the full run length, `truncated` is true when `value` was cut at 1024 characters.

Every strings/imports/capabilities page also carries `sha256` (the bytes the run analysed), `artifact_status` (the
artifact's current status) and `limitations`: empty while the artifact is `valid`; once it is `changed`/`missing` the
first limitation is "The artifact is now <status>; this result describes the bytes registered as <sha256>.", exactly as
in `GET /artifacts/:id/static` (§1.2). The data is still served (it describes the registered bytes), never as current.

```json
{"items": [{"offset": 2601, "encoding": "ascii", "kind": "url", "value": "http://malware.example.invalid/payload.exe", "length": 42, "truncated": false}],
 "page": {"limit": 3, "offset": 0, "total": 1}, "static_id": "sta_01a215149750a8f1", "result_id": "sres_01a21514974fcfbf",
 "sha256": "9f2c…", "artifact_status": "valid", "limitations": []}
```

### 1.4 `GET /artifacts/:id/imports`

`q` matches DLL or function name. Ordinal-only imports have `name: null`.

```json
{"items": [{"dll": "KERNEL32.dll", "name": "GetModuleHandleW", "ordinal": null, "delay_load": false},
           {"dll": "WS2_32.dll", "name": null, "ordinal": 23, "delay_load": false},
           {"dll": "SHELL32.dll", "name": "ShellExecuteW", "ordinal": null, "delay_load": true}],
 "page": {"limit": 3, "offset": 0, "total": 22}, "static_id": "sta_01a215149750a8f1", "result_id": "sres_01a21514974fcfbf",
 "sha256": "9f2c…", "artifact_status": "valid", "limitations": []}
```

### 1.5 `GET /artifacts/:id/capabilities`

`category` ∈ `injection keyboard_monitoring screen_capture cryptography persistence network credential_access
process_creation privilege`; `basis` ∈ `imported referenced inferred observed` (static analysis never emits `observed`);
`confidence` ∈ `low medium high` (whether the code *has* the capability, not intent). `source`: `sentinel.static` or the tool
(`capa`). `evidence[].type`: `import`, `string`, `api`, `url|ip|domain`, `manifest`, `tool_rule`. `id` is stable for the
same rule/basis/source.

```json
{"items": [{"id": "cap_df5d414f4882678a", "category": "injection", "name": "Cross-process memory and thread manipulation",
            "basis": "imported", "confidence": "high",
            "evidence": [{"type": "import", "value": "KERNEL32.dll!CreateRemoteThread"}, {"type": "import", "value": "KERNEL32.dll!VirtualAllocEx"},
                         {"type": "import", "value": "KERNEL32.dll!WriteProcessMemory"}],
            "description": "Uses APIs that can allocate or write memory in, or start threads in, other processes. Debuggers, installers, accessibility and security software use them too.",
            "source": "sentinel.static"},
           {"id": "cap_…", "category": "persistence", "name": "Autostart / persistence locations", "basis": "inferred", "confidence": "medium",
            "evidence": [{"type": "api", "value": "RegSetValueEx"}, {"type": "string", "value": "Software\\Microsoft\\Windows\\CurrentVersion\\Run"}],
            "description": "…", "source": "sentinel.static"},
           {"id": "cap_…", "category": "privilege", "name": "Privilege and security-sensitive operations", "basis": "referenced", "confidence": "low",
            "evidence": [{"type": "string", "value": "SeDebugPrivilege"}], "description": "…", "source": "sentinel.static"}],
 "page": {"limit": 3, "offset": 0, "total": 11}, "static_id": "sta_01a215149750a8f1", "result_id": "sres_01a21514974fcfbf",
 "sha256": "9f2c…", "artifact_status": "valid", "limitations": []}
```

### 1.6 Tools

```json
GET /tools
{"items": [{"id": "capa", "name": "capa", "description": "Mandiant capa: rule-based capability detection over disassembly.",
            "configured": true, "available": true, "version": "7.0.1", "status": "ok", "reason": null,
            "path": "C:\\Tools\\capa\\capa.exe", "sha256": "5f1c…", "requires_rules": false, "rules_dir": null,
            "configured_at": "2026-11-25T10:00:00.000Z", "checked_at": "2026-11-25T10:00:03.000Z",
            "limitations": ["Uses the rules bundled with the standalone capa.exe; output format may vary by version."]},
           {"id": "yara", "name": "YARA", "configured": false, "available": false, "version": null, "status": "unconfigured",
            "reason": "not configured; set a local tool path with POST /tools/yara/config", "requires_rules": true, "...": "..."}],
 "page": {"limit": 4, "offset": 0, "total": 4}}
```
Tool `status`: `unconfigured`, `configured` (not yet version-checked), `ok`, `error`, `changed` (file differs from the
configured SHA-256/size/mtime — reconfigure it), `missing`. `available` = `status == "ok"` and a version is known.

`POST /tools/yara/config {"path": "C:\\Tools\\yara\\yara64.exe", "rules_dir": "C:\\Rules\\local"}` → tool item with
`status: "configured"`. Then `POST /tools/yara/test {}` → 202 job; job `result: {"tool": <item with version>}`; a tool
whose version cannot be read ends the job `blocked` / `feature_unavailable` and the tool `status: "error"`.

Per-run tool result inside `GET /artifacts/:id/static` → `tools[]`:
```json
{"id": "die", "name": "Detect It Easy", "version": "3.09", "status": "ok", "reason": null, "duration_s": 1.2, "exit_code": 0,
 "findings": {"detections": [{"type": "Compiler", "name": "MSVC", "version": "19.36"}, {"type": "Packer", "name": "UPX", "version": "3.96"}]},
 "limitations": ["diec JSON layout differs between versions; unknown layouts are reported as errors."]}
```
Run statuses: `ok`, `error`, `timeout`, `output_limit`, `unavailable` (not ready, changed, or rules changed), `refused`.
`findings`: capa `{match_count, matches: [{rule, namespace, attack: ["T1055"]}]}` (library rules dropped; matches also
become `inferred` capabilities with `source: "capa"`); FLOSS `{counts: {floss_decoded, floss_stack, floss_tight}, strings_kept}`
(strings land in `/strings` with those encodings); DIE `{detections}` (packer/protector/cryptor entries become packing
reasons); YARA `{match_count, matches: [rule names]}`.

## 2. Evidence (LEDGER §6)

Written only when `investigation_id` is given; all `trust_class: "machine_observation"`, `source: "sentinel.static"`.

| kind | `data` |
|---|---|
| `static.summary` | `{artifact_id, static_id, sha256, level, status, format, error, file, pe: {pe_type, machine, arch, timestamp, subsystem, is_dll, entry_section, import_count, export_count, overlay_size, dotnet, sections[≤20]: {name, virtual_size, raw_size, entropy, characteristics}, tls_callbacks, has_certificate_table, version_info, manifest, resource_types, anomalies[≤20]}, packing, indicators[≤50], indicators_truncated, strings_summary, imports_summary, imported_dlls[≤50], tools: [{id, version, status}], file_times}` |
| `static.capabilities` | `{artifact_id, static_id, sha256, level, items: [capability ≤200]}` |
| `static.signature` | `{artifact_id, static_id, sha256, level, signature}` |

No strings list, no file paths and no raw bytes are put in evidence. A failed run with an investigation writes one
`static.summary` with `status: "failed"` and `error`. An `Analysis` row (`kind: "static.analysis"`, `tool:
"sentinel.staticanalysis"`, `config_digest` = cache key, `result: {static_id, result_id, status, cached}`) is created per run.

## 3. Python interfaces (for Agents 6, 9, 10)

`svc = ctx.services["staticanalysis"]` (`StaticService`):
- `svc.latest(artifact_id) -> dict` (§1.2), `svc.strings(aid, limit=, offset=, q=, kind=, encoding=) -> (items, total, run)`,
  `svc.imports(aid, limit=, offset=, q=)`, `svc.capabilities(aid, limit=, offset=, category=, basis=)`,
  `svc.page_identity(run) -> {sha256, artifact_status, limitations}` (the identity fields of those pages, §1.3).
- `svc.tools` (`ToolManager`): `list()`, `item(id)`, `configure(id, path, rules_dir=None)`, `verify(id)` (re-hash; raises
  `feature_unavailable`), `probe(id)`, `run(snapshot, sample_path, sample_sha256, timeout_s=)`.
- `svc.signature.observe(path) -> signature dict` (status mapping in §5).
- Test seams: `svc.worker_runner`, `svc.tools.runner`, `svc.signature.runner`.

Reusable building blocks (Agent 6 may reuse them for Ghidra; do not import private names):
- `sentinel.staticanalysis.runner.run_bounded(argv, *, input_bytes=None, timeout_s, max_stdout, max_stderr, cwd, env,
  memory_mb, single_process, ui_restricted=True, cancel_check) -> RunResult(returncode, stdout, stderr, timed_out,
  output_exceeded, duration_s, contained, containment_error)`: fixed list argv, `shell=False`, `CREATE_NO_WINDOW`,
  `BELOW_NORMAL_PRIORITY_CLASS`, process created suspended, assigned to a kill-on-close job object (optional per-process
  memory cap, single-process limit, UI restrictions), then resumed; stdout head-capped (process killed on overflow), stderr
  tail-capped; `cancel_check` (e.g. `job.check`) is polled and its exception propagates after the tree is killed.
- `runner.child_env(temp_dir=None)`: minimal environment (no API keys/proxies; PATH = System32).
- `runner.JobObject`, `runner.containment_feature()`.
- `sentinel.staticanalysis.peparse.sanitize(text, max_len)`: escape control/bidi/zero-width/surrogate characters.

## 4. Tool configuration rules

`path` must pass foundation `check_path` (absolute drive path; no UNC, device, ADS, `..`, wildcards, control characters),
end in `.exe`, have a file name starting with the tool's prefix (`capa`, `floss`, `diec`, `yara` — so `python.exe`,
`cmd.exe`, `powershell.exe` can never be configured), be an existing regular file (no symlink/junction/reparse point;
the real path must equal the given path), be a PE file, ≤ 1 GiB, and must not be a registered artifact. Its SHA-256,
size and mtime are stored; before every run (and version probe) it is re-hashed and refused on mismatch (`status:
"changed"`, audit `execution/static.tool.changed`). `details.errors[0].code` values: `invalid_path, device_path, unc_path,
not_absolute, alternate_data_stream, ambiguous_path, out_of_scope, not_exe, unexpected_tool_name, missing, link,
not_regular_file, not_directory, unreadable, not_pe, tool_is_artifact, rules_required, no_rules, unexpected`.

**Tool identity is checked by file name only.** The prefix rule stops an accidental or careless choice of a shell or
interpreter, but a renamed binary (for example `python.exe` copied to `capa.exe`) passes it: Sentinel does not verify
that the executable really is capa/FLOSS/diec/YARA (no publisher signature or version-resource check, because the
upstream builds are not consistently signed or versioned). The path is configured deliberately by the local user and its
SHA-256 is pinned from then on, so the residual risk is a user configuring a wrong binary, not a later swap. Configure
only binaries obtained from the upstream projects.

YARA `rules_dir`: same path rules, must be a real directory; only direct children `*.yar`/`*.yara` (regular, ≤ 4 MiB each,
≤ 256 files) are used; their names+hashes form `rules_digest`, re-checked before each run (changed → tool `unavailable`).

Fixed argument templates (`<sample>` is the artifact's registered path, pinned and re-hashed as described in §5.1; it is
never `argv[0]`):

| Tool | Version | Analysis |
|---|---|---|
| capa | `capa.exe --version` | `capa.exe -j -q <sample>` |
| FLOSS | `floss.exe --version` | `floss.exe -j -q --no static <sample>` |
| DIE | `diec.exe --version` | `diec.exe -j <sample>` |
| YARA | `yara64.exe --version` | `yara64.exe -w <rule files…> <sample>` |

Tool runs: private working/temp dir under `<data_dir>/static_tmp` (deleted afterwards), minimal environment, 4 GiB
per-process memory cap, `static.tool_timeout_s`, stdout cap 32 MiB (YARA 4 MiB), audit `execution/static.tool_run`
(exit code, duration, timeouts; never output). Flags and JSON layouts were written against current upstream
documentation and are **not verified against real binaries** here (no tools are installed); unknown layouts are reported
as tool `error`, never as findings.

## 5. Signature observation

`powershell.exe` (absolute path from `GetSystemDirectoryW`) `-NoProfile -NonInteractive -ExecutionPolicy Bypass -File
sentinel/staticanalysis/authenticode.ps1 -PathB64 <base64 UTF-8 path>`; the script decodes the path and calls
`Get-AuthenticodeSignature -LiteralPath`. Mapping: `Valid→valid`, `NotSigned→unsigned`, `HashMismatch|NotTrusted→invalid`,
`UnknownError|NotSupportedFileFormat|Incompatible|<other>→unverified`, tool failure/timeout/bad output → `error`.
`signature_type` (`authenticode|catalog|none|unknown`) distinguishes catalog-signed files. Timeout 60 s, stdout 64 KiB,
memory 1 GiB. The signature is observed on every run (not cached).

### 5.1 Path-based steps: pinning and its limits

The optional tools and `Get-AuthenticodeSignature` read the registered path (they cannot be fed bytes on stdin). For
that step the job opens the file with `CreateFileW(GENERIC_READ, FILE_SHARE_READ)` — a handle that denies every other
opener write, delete and rename access — checks that the pinned handle's file id is the registered one, re-hashes the
file under the pin (`ctx.artifacts.revalidate`), runs all tools and the signature check, checks that the path still
names the pinned file, and only then releases it. While pinned, the bytes the tools and Authenticode read are the
registered bytes: an in-place rewrite, truncation, append, delete or rename fails with a sharing violation. Readers that
allow read sharing (the tools, PowerShell) are unaffected. Outcomes:
- file changed/vanished before the pin, or the re-hash under the pin differs → `blocked`, `artifact_changed`;
- another process already holds the file open for writing or deletion, so it cannot be pinned → `failed`, `conflict`
  (`details.reason: "artifact_in_use"`); nothing path-based runs. Retry once the other process closes it.

Why a pin and not a private copy (as the Ghidra adapter uses): Authenticode on a copy would lose nothing for embedded
signatures, but **catalog signatures may not resolve for a copy** (catalog membership is looked up through the Windows
catalog database for the file being checked; a copy under a private name/location is not guaranteed to be matched), so a
catalog-signed OS binary could appear `unsigned`. The pin keeps the original path (and argv shape) while giving the
same guarantee for the bytes.

Remaining limits:
- Writers that bypass the file-system share check are not stopped: raw volume/disk writes and kernel-mode code (drivers,
  file-system filters) with administrator/SYSTEM rights.
- The pin covers the file's data, not its name's parents: if a parent directory is renamed and another file placed at
  the old path during the step, a tool started afterwards could read that file. The final path check catches a
  redirection still in place when the step ends (→ `blocked`), not one that was undone before then.
- A file mapped for writing (`MapViewOfFile`) by another process before the pin is refused like an open writer.
- Off Windows (development only) no pin is taken; the file is re-hashed before and after the step and the run carries
  the limitation "The file could not be locked against writes on this platform…".

## 6. Settings (`GET/POST /settings`, owner `staticanalysis`)

| key | default | range | effect |
|---|---|---|---|
| `static.max_file_bytes` | 67108864 (64 MiB) | 1 MiB – 512 MiB | largest artifact analysed (413 above) |
| `static.worker_timeout_s` | 120 | 5 – 1800 | parser worker wall clock |
| `static.worker_memory_mb` | 1024 | 128 – 8192 | worker job-object memory cap |
| `static.strings_min_length` | 5 | 4 – 64 | minimum string length (part of the cache key) |
| `static.strings_max` | 20000 | 100 – 200000 | strings kept per file (part of the cache key) |
| `static.tool_timeout_s` | 600 | 10 – 3600 | per optional tool run |

Job timeout = worker timeout + 300 s (+ 5 × tool timeout for `advanced`).

## 7. Feature flags (`GET /features`)

`staticanalysis.pe` (always available), `staticanalysis.worker_containment` (Windows job objects usable),
`staticanalysis.signature` (Windows PowerShell present), `staticanalysis.tool.capa|floss|die|yara` (configured, unchanged and
version-checked). Action `static.tool_run` (LEDGER §7, no approval) gates tool runs and version probes; when disabled,
advanced analysis runs the built-in parser only and says so in `limitations`.

## 8. Caching and identity

Cache key = digest of `{sha256, level, parser version, parser limits, static.strings_min_length, static.strings_max,
tools: [{id, version, sha256, rules_digest}]}`. Only `completed`, `malformed` and `unsupported` results are cached; `partial`
ones are not. A cache hit still re-hashes the file (under the §5.1 pin); a miss reads bytes with
`ctx.artifacts.read_verified` (must hash to the registered SHA-256). Files that change get a new SHA-256 on re-registration,
so stale results are never reused; the old artifact is marked `changed` and its runs and pages say so (§1.2, §1.3).

Storage: strings and imports are inserted in short write transactions (each commits after ~0.1 s, in chunks of 25 rows)
under a `static_results` row with status `pending` and no cache key; one final transaction sets the real status and the
cache key, so a result becomes visible and cacheable atomically and the SQLite write lock is never held long, even when
other in-process jobs keep the GIL busy. A failed store deletes its pending row (rows cascade); pending rows left by a
process that stopped mid-store are deleted on the first store of the next process. `pending` is never served.

## 9. Limitations

- Parsing runs in `python -I -S -B worker.py` (isolated mode; `-m sentinel.staticanalysis.worker` cannot import the package
  under `-I`) under the same user account: there is no AppContainer/low-integrity token or network firewall rule; the
  worker simply contains no network, file or process code and is single-process, memory-capped and UI-restricted.
- RVA mapping follows section headers (raw pointers aligned down to 512 bytes); exotic loader behaviours (overlapping
  headers, section alignment < page size quirks) may be reported differently from Windows' loader. Section entropy is
  computed over the disjoint segments the section boundaries form, so each byte is read once however many (up to 96)
  section headers overlap it; values equal a per-section computation.
- Not parsed: Rich header, relocations, load config/CFG tables, .NET metadata (only flagged `dotnet`), resource names below the
  type level, PE checksum validation, ELF/Mach-O (reported `unsupported`).
- Strings: printable ASCII and ASCII-range UTF-16LE only; domains are matched against a curated TLD list; IPs inside
  version strings are skipped heuristically. `scope` for IPs follows Python's `ipaddress` (documentation ranges are `private`).
- Capability rules are an API/string heuristic; dynamic API resolution, managed code and obfuscation hide capabilities.
