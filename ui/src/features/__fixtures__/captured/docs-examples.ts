// JSON examples from the backend API docs (docs/api/ai.md, intel.md, rules.md, static.md): same keys and values, with
// some long limitation lists shortened. Examples the docs
// abbreviate with non-JSON placeholders (`{…}`) or partial objects are not included; the captured real responses
// in contract.ts cover those shapes. SYNTHETIC documentation data; used only by tests.

/** docs/api/ai.md §5 Providers */
export const aiProviderDoc = {
  schema_version: 1, id: "aip_…", name: "Local Ollama", kind: "openai_compatible", locality: "local",
  endpoint: "http://127.0.0.1:11434/v1", endpoint_host: "127.0.0.1", enabled: true, has_credential: false,
  default_model: "llama3.1:8b", models: null, models_fetched_at: null,
  pricing: { input_per_mtok: null, output_per_mtok: null, currency: "USD", price_known: false },
  limits: { timeout_s: 60.0, max_output_tokens: 2048 }, json_mode: true, revision: 1,
  created_at: "…Z", updated_at: "…Z",
  limitations: ["Pricing is unknown; cost estimates are null.", "Models have not been discovered; run GET /providers/:id/models."],
}

/** docs/api/ai.md §5 Estimate */
export const aiEstimateDoc = {
  estimate: {
    operation: "explain", mode: "quick", provider_id: "aip_…", model: "cloud-model", locality: "cloud",
    input_tokens: 1546, output_tokens: 1200, max_attempts: 2, worst_case_tokens: 5530,
    cost: 0.000952, worst_case_cost: 0.00191, price_known: true, currency: "USD",
    seconds: null, seconds_basis: "no timing history for this provider and model",
    token_heuristic: "tokens = 3 + sum(4 + ceil(chars / 4)) over messages",
    budget: { max_cost: 0.05, max_tokens: null, ok: true, reason: null },
    requires_approval: true, approval_action: "ai.cloud_transfer",
    approval_request: {
      action: "ai.cloud_transfer", target: { investigation_id: "inv_…" },
      params: { operation: "explain", provider_id: "aip_…", model: "cloud-model", mode: "quick", budget: { max_cost: 0.05, max_tokens: null } }, confirm: true,
    },
    cache: { hit: false, analysis_id: null },
    context_digest: "5150e2…", evidence_digest: "96992c…",
    unavailable_fields: ["sha256", "publisher", "file_version", "parent_process_identity", "network_links", "vt_result", "install_date_estimate", "persistence_findings", "memory_findings"],
    available: true, unavailable_reason: null,
    transfer_preview: {
      payload_digest: "84ffee…", redacted: true,
      fields_sent: ["$.context_version", "$.subject.path[0].value", "…"], fields_sent_truncated: false,
      fields_redacted: ["$.evidence[0].data.command_line", "$.evidence[0].data.path", "$.subject.command_line[0].value", "$.subject.path[0].value"],
      prompt_version: "sentinel-ai-prompt/1",
      preview_text: 'The investigation evidence follows as JSON data. …"command_line":"sample.exe --password=\\u003credacted\\u003e C:\\\\Users\\\\\\u003cuser\\u003e\\\\cfg.dat"…',
      preview_truncated: false, note: "Exact redacted text that would be sent (system instructions are fixed and documented).",
    },
    limitations: ["Token counts are estimates (…); actual usage comes from the provider."],
  },
}

/** docs/api/ai.md §5 Analysis */
export const aiAnalysisDoc = {
  schema_version: 1, id: "an_…", investigation_id: "inv_…", kind: "ai.explain", status: "completed",
  evidence_digest: "96992c…", context_digest: "5150e2…", provider_id: "aip_…", provider_name: "Example Cloud",
  locality: "cloud", model: "cloud-model", mode: "quick", prompt_version: "sentinel-ai-prompt/1",
  config_digest: "967410…", cache_key: "0c7130…", cached: false, cache_source_id: null,
  usage: { input_tokens: 900, output_tokens: 150, cost: 0.000225, price_known: true, currency: "USD", estimated: false, attempts: 1 },
  result: {
    verdict: "suspicious", confidence: "medium", summary: "An unsigned binary running from a fixture folder.",
    claims: [{ text: "The binary is not signed.", stance: "supports", evidence_refs: ["ev_…"] }],
    contrary_evidence: [{ text: "No network activity is recorded.", evidence_refs: ["ev_…"] }],
    unknowns: ["File hash"], recommendations: [{ text: "Check where the file came from.", kind: "investigate" }],
    proposal: null,
  },
  failure: null,
  validation: { ignored_keys: [], defaulted: [], rejected: [], proposal: null },
  transfer: { locality: "cloud", redacted: true, payload_digest: "84ffee…", fields_sent_count: 66, fields_redacted: ["$.subject.command_line[0].value", "…"], approval_id: "apv_…", sent: true },
  limitations: [],
  provenance: { source: "sentinel.ai", tool: "sentinel.ai/openai_compatible", tool_version: "sentinel-ai-prompt/1", collected_at: "…Z", provider_id: "aip_…", model: "cloud-model", locality: "cloud" },
  job_id: "job_…", created_at: "…Z",
}

/** docs/api/ai.md §5 Usage */
export const aiUsageDoc = {
  schema_version: 1, since: null,
  totals: { calls: 4, input_tokens: 3600, output_tokens: 600, cost: 0.000225, currency: "USD", cost_complete: false, unknown_price_calls: 3, failed_calls: 0, cache_hits: 0 },
  items: [
    { provider_id: "aip_…", provider_name: "Local Ollama", locality: "local", model: "llama3.1:8b", calls: 2, input_tokens: 1800, output_tokens: 300, cost: null, unknown_price_calls: 2, failed_calls: 0, cost_complete: false, currency: "USD" },
  ],
  limitations: ["…"],
}

/** docs/api/intel.md §3 GET /intelligence/providers item */
export const intelProviderDoc = {
  id: "virustotal", name: "VirusTotal", locality: "remote", endpoint_host: "www.virustotal.com",
  indicator_types: ["sha256", "domain", "ip"], requires_credential: true, adapter_version: "vt-v3.1",
  terms_note: "VirusTotal API v3 (personal API key). Public keys are for non-commercial use ...",
  enabled: true, has_credential: true, configured: true, available: true,
  reason: "configured; lookups need an intel.lookup approval and network.outbound_enabled",
  ttl_s: 21600, ttl_by_type: { sha256: 86400, domain: 21600, ip: 21600 },
}

/** docs/api/intel.md §3 GET /analysis/research/:id */
export const intelResearchDoc = {
  schema_version: 1, id: "rsr_01a2…", status: "completed", investigation_id: "inv_01a2…", job_id: "job_01a2…",
  approval_id: "apv_01a2…",
  request: { indicators: [{ type: "sha256", value: "37c5…" }, { type: "ip", value: "93.184.216.34" }], providers: ["virustotal", "abuseipdb", "autoruns_vt"], force_refresh: false },
  items: [
    {
      indicator: { type: "sha256", value: "37c5…" }, provider: "virustotal", status: "ok", cached_status: null,
      assessment: "flagged", fetched_at: "2026-01-01T00:00:00.000Z", expires_at: "2026-01-02T00:00:00.000Z", stale: false,
      summary: { known: true, last_analysis_stats: { malicious: 5, suspicious: 0, undetected: 60, harmless: 0, "...": 0 }, engines_total: 70, malicious: 5, suspicious: 0, last_analysis_at: "2026-01-01T00:00:00.000Z", reputation: 0, meaningful_name: "fixture.exe", type_description: "Win32 EXE", size: 1234, threat_label: null, first_submission_at: null, names_count: 1 },
      source_ids: ["src_01a2…"], error: null, retry_after_s: null, cache_fallback: false, evidence_id: "ev_01a2…",
    },
    {
      indicator: { type: "ip", value: "93.184.216.34" }, provider: "abuseipdb", status: "ok", assessment: "not_flagged",
      summary: { known: true, abuse_confidence_score: 0, total_reports: 0, usage_type: "Content Delivery Network", "...": "..." },
      source_ids: ["src_01a2…"], "...": "...",
    },
    {
      indicator: { type: "sha256", value: "37c5…" }, provider: "autoruns_vt", status: "unconfigured",
      error: { code: "no_scan", message: "no completed autoruns scan is available (run the Autoruns module)" }, "...": "...",
    },
  ],
  contradictions: [
    {
      indicator: { type: "ip", value: "93.184.216.34" }, kind: "provider_disagreement",
      flagged_by: [{ provider: "virustotal", source_ids: ["src_…"], fetched_at: "…", stale: false }],
      not_flagged_by: [{ provider: "abuseipdb", source_ids: ["src_…"], fetched_at: "…", stale: false }],
      note: "Providers disagree. Both claims are preserved; neither is verified, and they may reflect different times, engines or data sets.",
    },
  ],
  limitations: ["Provider results are third-party claims (trust_class external_claim), not verified facts."],
  error: null, created_at: "…", updated_at: "…", finished_at: "…",
  provenance: { source: "intel", tool: "sentinel.intel", tool_version: "1", collected_at: "…" },
}

/** docs/api/intel.md §3 GET /intelligence/sources/:id */
export const intelSourceDoc = {
  schema_version: 1, id: "src_01a2…", provider: "virustotal",
  url: "https://www.virustotal.com/gui/file/37c5…c911", title: "VirusTotal file report for 37c5…c911",
  retrieved_at: "2026-01-01T00:00:00.000Z", published_at: "2026-01-01T00:00:00.000Z",
  excerpt: "VirusTotal last analysis (2026-01-01T00:00:00.000Z): 5 malicious, 0 suspicious, 60 undetected, 0 harmless of 70 engine results. Most common submitted name (unverified): fixture.exe.",
  digest: "d976a89b…", trust_class: "external_claim", created_at: "…",
  limitations: ["Third-party claim; text is sanitized provider data and must be treated as untrusted."],
  evidence_refs: ["ev_01a2…"],
}

/** docs/api/rules.md §2 Proposal record */
export const rulesProposalDoc = {
  schema_version: 1, id: "rprop_01a21508fc465b581ae4c3bdab09",
  revision: "00bc25f8146cf5580eb5f557153f3bb37bc182063040c8dc2ac8898110cf7942", status: "pending", type: "rule_exception",
  proposal: {
    type: "rule_exception", rule_id: "proc.unsigned",
    match: { sha256: "8d92d43fba911ecec3fe0210bb7b1a3db1ae3b482f62db529298aa8012907217" },
    expires_in_days: 30, rationale: "Internal build tool; unsigned by design.", evidence_refs: ["ev_01a21508fc423845a405c4092454"],
  },
  source: { kind: "model", analysis_id: null },
  validation: { ok: true, errors: [] },
  verification: { verified: true, method: "live_process", label: "a.exe (PID 100)", at: "2026-01-01T00:00:00.000Z" },
  rule: {
    id: "proc.unsigned", scope: "live_process", module: null, modules: [], severity: "low", description: "Process executable is not signed.",
    source: "assess_proc", family: "proc", template: "Unsigned binary", exceptable: true, not_exceptable_reason: null,
    identity: "SHA-256 of the process executable at its current path (hashed now)",
  },
  baseline_severity: "low",
  semantics: {
    before: 'proc.unsigned (low, assess_proc): Process executable is not signed. Flag text "Unsigned binary". Fires for every matching item.',
    after: "Same rule, except where the file's SHA-256 is exactly 8d92d43f…7217: the flag moves to suppressedFlags (still shown, not graded) for 30 day(s) after acceptance. Baseline severity low is kept as baselineLevel.",
    condition: { rule_id: "proc.unsigned", sha256: "8d92d43f…7217", path: null, signer: null },
    effect: "suppress", baseline_severity: "low", new_severity: null,
  },
  investigation_id: "inv_01a21508fc421758c693fd0862ff", evidence_refs: ["ev_01a21508fc423845a405c4092454"],
  rule_revision: "5cc53f7fa066a5f7268c899adc7f1d428b294fd1c054e4af9c51181a0bbdcf86", exception_id: null, decision: null,
  created_at: "2026-01-01T00:00:00.000Z", updated_at: "2026-01-01T00:00:00.000Z", expires_at: "2026-01-08T00:00:00.000Z",
  limitations: [],
}

/** docs/api/rules.md §2 Accept / Exception */
export const rulesExceptionDoc = {
  schema_version: 1, id: "rexc_01a21508fc54d23548bfc7df18fb", status: "active", effective: true, type: "rule_exception",
  rule_id: "proc.unsigned", rule: { id: "proc.unsigned", severity: "low", description: "Process executable is not signed.", scope: "live_process" },
  match: { sha256: "8d92d43fba911ecec3fe0210bb7b1a3db1ae3b482f62db529298aa8012907217", path: null, signer: null },
  baseline_severity: "low", new_severity: null, proposal_id: "rprop_01a21508fc465b581ae4c3bdab09",
  proposal_revision: "00bc25f8…7942", preview_id: "rpv_01a21508fc4f7092f197f682daf6", approval_id: "apv_01a21508fc51ec94807f456ef1eb",
  investigation_id: "inv_01a21508fc421758c693fd0862ff", rule_revision_before: "5cc53f7f…cf86", rule_revision_after: "18b2efbc…f4fb",
  created_at: "2026-01-01T00:00:00.000Z", expires_at: "2026-01-31T00:00:00.000Z", ended_at: null, end_reason: null,
  rollback_approval_id: null,
  limitations: ["Applies only where the item's file currently hashes to this exact SHA-256; a modified or replaced file re-enables the rule."],
}

/** docs/api/static.md §1.2 GET /artifacts/:id/static (limitation lists shortened) */
export const staticResultDoc = {
  schema_version: 1, id: "sta_01a215149750a8f1", artifact_id: "art_01a2151497159f0f",
  sha256: "a152dcb1581d6725a3d6cffc8892bb8d4438c2ccb68a59d15b6b4ca7221416dd", level: "basic", status: "completed",
  format: "pe", artifact_status: "valid", cached: false, result_id: "sres_01a21514974fcfbf",
  file: { size: 4096, entropy: 2.4051 },
  pe: {
    pe_type: "PE32+", machine: "AMD64", machine_raw: 34404, arch: "x64",
    timestamp: "2023-09-12T06:06:56Z", timestamp_raw: 1694498816, subsystem: "windows_gui", subsystem_raw: 2,
    is_dll: false, characteristics: ["executable_image", "large_address_aware"],
    dll_characteristics: ["high_entropy_va", "dynamic_base", "nx_compat", "terminal_server_aware"],
    entry_point: 4096, entry_section: ".text", image_base: "0x0000000140000000", size_of_image: 16384,
    size_of_headers: 1024, checksum: 0, linker_version: "14.0", os_version: "6.0", subsystem_version: "6.0",
    section_count_declared: 3,
    sections: [
      { name: ".text", virtual_address: 4096, virtual_size: 16, raw_offset: 1024, raw_size: 512, entropy: 0.2112, characteristics: ["code", "execute", "read"], characteristics_raw: 1610612768 },
      { name: ".rdata", virtual_address: 8192, virtual_size: 1324, raw_offset: 1536, raw_size: 1536, entropy: 3.8143, characteristics: ["initialized_data", "read"], characteristics_raw: 1073741888 },
      { name: ".rsrc", virtual_address: 12288, virtual_size: 517, raw_offset: 3072, raw_size: 1024, entropy: 2.0173, characteristics: ["initialized_data", "read"], characteristics_raw: 1073741888 },
    ],
    import_count: 22, import_dll_count: 5, imports_truncated: false,
    export_count: 0, export_count_declared: 0, export_name: null, exports: [], exports_truncated: false,
    resources: {
      count: 2, types: ["manifest", "version"], by_type: { manifest: 1, version: 1 }, total_size: 357,
      version_info: { CompanyName: "Fixture\\u202eexe.txt", ProductName: "Fixture" },
      manifest: { execution_level: "requireAdministrator", ui_access: false, auto_elevate: false },
    },
    overlay_size: 0, overlay: { offset: null, size: 0, certificate_bytes: 0, entropy: null },
    tls: null, dotnet: false, certificate: null, debug: { pdb: null, entries: 0 }, anomalies: [],
  },
  signature: {
    status: "unsigned", raw_status: "NotSigned", status_message: "fixture", signature_type: "none",
    is_os_binary: false, signer: null, signer_certificate: null, timestamped: false, timestamper: null,
    observed_at: "2026-11-25T23:40:00.719Z", tool: "Get-AuthenticodeSignature",
    limitations: ["A valid signature identifies who signed the file; it is not evidence that the file is safe."],
  },
  file_times: {
    modified: "2026-11-25T23:40:00.601Z", created: "2026-11-25T23:40:00.601Z",
    install_time_estimate: {
      value: "2026-11-25T23:40:00.601Z", confidence: "low", basis: "creation time of this file on the local NTFS volume",
      provenance: { source: "filesystem", tool: "os.stat", tool_version: null, collected_at: "2026-11-25T23:40:00.720Z" },
      limitations: ["It is when this copy appeared on disk, not when the program first ran."],
    },
  },
  packing: { suspected: false, confidence: "low", reasons: [], limitations: ["Packing is not a malicious verdict."] },
  imports_summary: { count: 22, dll_count: 5, truncated: false, dlls: [{ dll: "ADVAPI32.dll", count: 5 }] },
  strings_summary: { stored: 46, seen: 46, truncated: false, by_kind: { url: 1, ip: 1, domain: 1, path: 1, registry: 1, plain: 41 }, by_encoding: { ascii: 37, utf16le: 9 }, min_length: 5, max_kept: 20000 },
  indicators: [
    { type: "url", value: "http://malware.example.invalid/payload.exe", count: 1, first_offset: 2601 },
    { type: "ip", value: "198.51.100.77", count: 1, first_offset: 2780, scope: "private" },
    { type: "domain", value: "beacon.example.com", count: 1, first_offset: 2802 },
  ],
  indicators_truncated: false, capability_count: 11, tools: [], error: null,
  evidence_refs: ["ev_01a2151497502dc1", "ev_01a215149751d9f6", "ev_01a215149751f83c"],
  investigation_id: "inv_01a2151497184fe9", job_id: "job_01a21514971be6bd",
  limitations: ["Static analysis reads the file's bytes only; nothing was executed or loaded."],
  provenance: { source: "sentinel.static", tool: "sentinel.staticanalysis", tool_version: "1.0.0", collected_at: "2026-11-25T23:40:00.700Z" },
  analyzed_at: "2026-11-25T23:40:00.700Z", created_at: "2026-11-25T23:40:00.721Z",
}

/** docs/api/static.md §1.3 */
export const staticStringsDoc = {
  items: [{ offset: 2601, encoding: "ascii", kind: "url", value: "http://malware.example.invalid/payload.exe", length: 42, truncated: false }],
  page: { limit: 3, offset: 0, total: 1 }, static_id: "sta_01a215149750a8f1", result_id: "sres_01a21514974fcfbf",
}

/** docs/api/static.md §1.4 */
export const staticImportsDoc = {
  items: [
    { dll: "KERNEL32.dll", name: "GetModuleHandleW", ordinal: null, delay_load: false },
    { dll: "WS2_32.dll", name: null, ordinal: 23, delay_load: false },
    { dll: "SHELL32.dll", name: "ShellExecuteW", ordinal: null, delay_load: true },
  ],
  page: { limit: 3, offset: 0, total: 22 }, static_id: "sta_01a215149750a8f1", result_id: "sres_01a21514974fcfbf",
}

/** docs/api/static.md §1.6 (the "..." placeholder of the second item is omitted) */
export const staticToolsDoc = {
  items: [
    {
      id: "capa", name: "capa", description: "Mandiant capa: rule-based capability detection over disassembly.",
      configured: true, available: true, version: "7.0.1", status: "ok", reason: null,
      path: "C:\\Tools\\capa\\capa.exe", sha256: "5f1c…", requires_rules: false, rules_dir: null,
      configured_at: "2026-11-25T10:00:00.000Z", checked_at: "2026-11-25T10:00:03.000Z",
      limitations: ["Uses the rules bundled with the standalone capa.exe; output format may vary by version."],
    },
    { id: "yara", name: "YARA", configured: false, available: false, version: null, status: "unconfigured", reason: "not configured; set a local tool path with POST /tools/yara/config", requires_rules: true },
  ],
  page: { limit: 4, offset: 0, total: 4 },
}
