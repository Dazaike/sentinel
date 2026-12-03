/**
 * v1 contract shapes as runtime checks + inferred types.
 * Foundation: docs/api/foundation.md. AI: docs/api/ai.md. Intel: docs/api/intel.md. Rules: docs/api/rules.md
 * (all merged; checked against captured real responses in features/contract.test.ts). Static: LEDGER §8
 * (not merged yet). Owners may add fields, which these checks ignore.
 */
import {
  arr,
  bool,
  fraction,
  int,
  InvalidResponseError,
  literal,
  nullable,
  num,
  obj,
  oneOf,
  optional,
  parse,
  record,
  str,
  tuple2,
  unknownValue,
  withDefault,
  type Check,
  type Infer,
} from "./validate"

const strs = arr(str)
const limitations = withDefault(strs, [] as string[])

export const pageInfo = obj({ limit: int, offset: int, total: nullable(int) })
export const paged = <T>(item: Check<T>) => obj({ items: arr(item), page: pageInfo })
export type Paged<T> = { items: T[]; page: Infer<typeof pageInfo> }
/** Feature-package lists: `page` is expected but tolerated missing (non-paginated owner endpoints). */
export const items = <T>(item: Check<T>) => obj({ items: arr(item), page: optional(pageInfo) })

export const provenance = withDefault(
  obj({ source: optional(str), tool: optional(nullable(str)), tool_version: optional(nullable(str)), collected_at: optional(nullable(str)) }),
  {},
)
export type Provenance = Infer<typeof provenance>

// ---------------------------------------------------------------- foundation

export const SEVERITIES = ["high", "med", "low", "info"] as const
const flag = tuple2(oneOf(SEVERITIES), str)

export const INVESTIGATION_STATUSES = ["open", "in_progress", "closed"] as const
export const TARGET_TYPES = ["process", "connection", "finding", "artifact", "search", "folder"] as const
export const TRUST_CLASSES = ["machine_observation", "external_claim", "model_interpretation", "user_assertion"] as const
export type TrustClass = (typeof TRUST_CLASSES)[number]

export const evidence = obj({
  id: str,
  investigation_id: nullable(str),
  kind: str,
  source: str,
  trust_class: oneOf(TRUST_CLASSES),
  observed_at: nullable(str),
  data: unknownValue,
  limitations,
  provenance,
  digest: str,
  supersedes: withDefault(nullable(str), null),
  superseded_by: withDefault(nullable(str), null),
  created_at: str,
})
export type Evidence = Infer<typeof evidence>

export const ruleSeverity = obj({
  level: int,
  severity: oneOf(["high", "med", "low", "info", "none"] as const),
  flags: arr(flag),
  excluded: withDefault(unknownValue, null),
  excluded_flags: withDefault(arr(flag), []),
  source: str,
})
export type RuleSeverity = Infer<typeof ruleSeverity>

export const investigation = obj({
  id: str,
  target: obj({ type: oneOf(TARGET_TYPES), id: str, label: str }),
  status: oneOf(INVESTIGATION_STATUSES),
  notes: str,
  revision: int,
  snapshot_evidence_id: nullable(str),
  rule_severity: ruleSeverity,
  created_at: str,
  updated_at: str,
  limitations,
  evidence_refs: optional(strs),
  snapshot: optional(nullable(evidence)),
})
export type Investigation = Infer<typeof investigation>
export type InvestigationStatus = Investigation["status"]

export type InvestigationTarget =
  | { type: "process"; pid: number; start?: string }
  | { type: "connection"; pid: number; proto?: "tcp" | "udp"; la?: string; lp?: number; ra?: string; rp?: number }
  | { type: "finding"; module: string; key: string }
  | { type: "artifact"; artifact_id: string }
  | { type: "search"; query: string; scopes?: string[] }
  | { type: "folder"; path: string; recursive?: boolean; max_files?: number }

export const JOB_STATES = [
  "queued",
  "preflight",
  "awaiting_approval",
  "running",
  "cancel_requested",
  "cancelled",
  "partial",
  "completed",
  "failed",
  "interrupted",
  "blocked",
] as const
export type JobState = (typeof JOB_STATES)[number]
export const TERMINAL_STATES: readonly JobState[] = ["cancelled", "partial", "completed", "failed", "interrupted", "blocked"]

const jobError = nullable(obj({ code: str, message: withDefault(str, ""), details: optional(unknownValue) }))
export const resultRef = obj({ kind: str, id: str })
export type ResultRef = Infer<typeof resultRef>

export const job = obj({
  id: str,
  type: str,
  state: oneOf(JOB_STATES),
  stage: nullable(str),
  progress: nullable(fraction),
  error: jobError,
  result_refs: withDefault(arr(resultRef), []),
  cancel_requested: withDefault(bool, false),
  investigation_id: withDefault(nullable(str), null),
  created_at: str,
  started_at: withDefault(nullable(str), null),
  finished_at: withDefault(nullable(str), null),
  updated_at: str,
  limitations,
  result: optional(unknownValue),
  partial: optional(unknownValue),
})
export type Job = Infer<typeof job>

export const jobEvent = obj({ seq: int, at: str, type: str, data: withDefault(record(unknownValue), {}) })
export type JobEvent = Infer<typeof jobEvent>

export const jobEventsPage = obj({
  items: arr(jobEvent),
  after: int,
  next_after: int,
  job: obj({ id: str, state: oneOf(JOB_STATES), stage: nullable(str), progress: nullable(fraction) }),
  terminal: bool,
})

export const accepted = obj({ job, estimate: withDefault(unknownValue, null) })

export const approval = obj({
  id: str,
  action: str,
  status: oneOf(["active", "consumed", "expired"] as const),
  binding_digest: str,
  binding: withDefault(record(unknownValue), {}),
  preview: withDefault(unknownValue, {}),
  scope: withDefault(nullable(str), null),
  created_at: str,
  expires_at: str,
  consumed_at: withDefault(nullable(str), null),
})
export type Approval = Infer<typeof approval>
export const approvalEnvelope = obj({ approval })

export const settingItem = obj({
  key: str,
  value: unknownValue,
  default: unknownValue,
  description: withDefault(str, ""),
  owner: withDefault(str, ""),
  revision: int,
  updated_at: nullable(str),
})
export type SettingItem = Infer<typeof settingItem>
export const settings = obj({ revision: int, items: arr(settingItem) })
export const settingSet = obj({ revision: int, item: settingItem })

const featureFlag = obj({ available: bool, enabled: bool, reason: withDefault(str, ""), owner: optional(str) })
export type FeatureFlag = Infer<typeof featureFlag>
export const features = obj({
  features: record(featureFlag),
  actions: withDefault(
    arr(
      obj({
        name: str,
        owner: withDefault(str, ""),
        requires_approval: bool,
        enabled: bool,
        locked: withDefault(bool, false),
        reason: withDefault(nullable(str), null),
        has_binder: withDefault(bool, false),
      }),
    ),
    [],
  ),
})
export type Features = Infer<typeof features>

export const auditEvent = obj({
  id: str,
  seq: int,
  at: str,
  category: str,
  action: str,
  outcome: str,
  actor: str,
  request_id: nullable(str),
  target: nullable(str),
  details: withDefault(unknownValue, {}),
})
export type AuditEvent = Infer<typeof auditEvent>
export const AUDIT_CATEGORIES = ["approval", "rules", "outbound", "job", "execution", "settings", "artifact", "credential", "investigation", "system"] as const

export const artifact = obj({
  id: str,
  sha256: str,
  size: int,
  format: str,
  display_name: str,
  path: withDefault(str, ""),
  status: str,
  registered_at: withDefault(nullable(str), null),
  last_verified_at: withDefault(nullable(str), null),
  limitations,
})
export type Artifact = Infer<typeof artifact>

// ---------------------------------------------------------------- AI (Agent 2, docs/api/ai.md §5)

export const LOCALITIES = ["local", "cloud"] as const
export type Locality = (typeof LOCALITIES)[number]

export const aiProvider = obj({
  id: str,
  name: str,
  kind: str,
  locality: oneOf(LOCALITIES),
  endpoint: withDefault(str, ""),
  endpoint_host: withDefault(nullable(str), null),
  enabled: bool,
  has_credential: bool,
  default_model: nullable(str),
  models: nullable(strs),
  models_fetched_at: withDefault(nullable(str), null),
  pricing: obj({
    input_per_mtok: nullable(num),
    output_per_mtok: nullable(num),
    currency: withDefault(str, "USD"),
    price_known: withDefault(bool, false),
  }),
  limits: obj({ timeout_s: nullable(num), max_output_tokens: nullable(int) }),
  json_mode: withDefault(bool, true),
  revision: withDefault(nullable(int), null),
  limitations,
  /** Present on `POST /providers` answers (e.g. "API key removed after an endpoint origin change"). */
  notes: withDefault(strs, []),
})
export type AiProvider = Infer<typeof aiProvider>

/** `GET /providers/:id/models` (QA-24): the stored discovery result, read without any network call. */
export const providerModels = obj({
  provider_id: withDefault(nullable(str), null),
  items: strs,
  discovered_at: nullable(str),
  /** True when never discovered, or discovered more than 24 h ago. */
  stale: bool,
})
export type ProviderModels = Infer<typeof providerModels>

export const transferPreview = obj({
  payload_digest: str,
  redacted: withDefault(bool, false),
  fields_sent: strs,
  fields_sent_truncated: withDefault(bool, false),
  fields_redacted: strs,
  prompt_version: withDefault(nullable(str), null),
  preview_text: str,
  preview_truncated: withDefault(bool, false),
  note: withDefault(nullable(str), null),
})
export type TransferPreview = Infer<typeof transferPreview>

/** `POST /approvals` body the server prepared; the UI sends it verbatim after the user confirms. */
export const approvalRequest = obj({ action: str, target: record(unknownValue), params: record(unknownValue), confirm: withDefault(literal(true), true) })
export type ApprovalRequest = Infer<typeof approvalRequest>

export const ESTIMATE_LOCALITIES = ["local", "cloud", "mixed"] as const
const budgetEcho = withDefault(
  obj({ max_cost: withDefault(nullable(num), null), max_tokens: withDefault(nullable(int), null), ok: withDefault(bool, true), reason: withDefault(nullable(str), null) }),
  { max_cost: null, max_tokens: null, ok: true, reason: null },
)

export const REASONING_LEVELS = ["off", "low", "medium", "high", "xhigh", "max"] as const
export type ReasoningLevel = (typeof REASONING_LEVELS)[number]

const estimateFields = {
  operation: withDefault(str, "explain"),
  mode: withDefault(nullable(str), null),
  provider_id: withDefault(nullable(str), null),
  model: withDefault(nullable(str), null),
  locality: oneOf(ESTIMATE_LOCALITIES),
  input_tokens: nullable(int),
  output_tokens: nullable(int),
  max_attempts: withDefault(nullable(int), null),
  worst_case_tokens: withDefault(nullable(int), null),
  cost: nullable(num),
  worst_case_cost: withDefault(nullable(num), null),
  price_known: bool,
  currency: withDefault(str, "USD"),
  seconds: nullable(num),
  seconds_basis: withDefault(nullable(str), null),
  budget: budgetEcho,
  requires_approval: bool,
  approval_action: withDefault(nullable(str), null),
  approval_request: withDefault(nullable(approvalRequest), null),
  cache: withDefault(obj({ hit: bool, analysis_id: withDefault(nullable(str), null) }), { hit: false, analysis_id: null }),
  evidence_digest: withDefault(nullable(str), null),
  unavailable_fields: withDefault(strs, []),
  available: withDefault(bool, true),
  unavailable_reason: withDefault(nullable(str), null),
  transfer_preview: withDefault(nullable(transferPreview), null),
  /** Reasoning level of the estimate and the token allowance it adds to the output cap. */
  reasoning: withDefault(obj({ level: withDefault(oneOf(REASONING_LEVELS), "off"), effort: withDefault(nullable(str), null), allowance_tokens: withDefault(int, 0) }), {
    level: "off",
    effort: null,
    allowance_tokens: 0,
  }),
  limitations,
}

export const estimate = obj(estimateFields)
export type Estimate = Infer<typeof estimate>
export const estimateEnvelope = obj({ estimate })

export const VERDICTS = ["likely_legitimate", "expected_but_risky", "potentially_unwanted", "suspicious", "likely_malicious", "inconclusive"] as const
export type VerdictValue = (typeof VERDICTS)[number]
export const CONFIDENCE = ["low", "medium", "high"] as const

export const proposal = obj({
  type: oneOf(["rule_exception", "severity_adjustment"] as const),
  rule_id: str,
  match: obj({ sha256: str, path: optional(nullable(str)), signer: optional(nullable(str)) }),
  new_severity: optional(nullable(str)),
  expires_in_days: int,
  rationale: str,
  evidence_refs: strs,
})
export type Proposal = Infer<typeof proposal>

const refs = withDefault(strs, [] as string[])
export const verdict = obj({
  verdict: oneOf(VERDICTS),
  confidence: oneOf(CONFIDENCE),
  summary: str,
  claims: withDefault(arr(obj({ text: str, stance: oneOf(["supports", "contradicts", "context"] as const), evidence_refs: refs })), []),
  contrary_evidence: withDefault(arr(obj({ text: str, evidence_refs: refs })), []),
  unknowns: withDefault(strs, []),
  recommendations: withDefault(
    arr(obj({ text: str, kind: oneOf(["investigate", "monitor", "remove_manually", "no_action", "collect_more"] as const) })),
    [],
  ),
  proposal: withDefault(nullable(proposal), null),
})
export type Verdict = Infer<typeof verdict>

export const chatAnswer = obj({ answer: str, evidence_refs: refs, unknowns: withDefault(strs, []) })
export type ChatAnswer = Infer<typeof chatAnswer>

/**
 * What happened to the requested reasoning level, plus the reasoning text the model returned. `text` is untrusted
 * model output: render it as escaped text, never use it for validation, approvals or prompts.
 */
export const reasoningRecord = obj({
  requested: withDefault(oneOf(REASONING_LEVELS), "off"),
  /** True when the `reasoning_effort` parameter was actually sent to the provider. */
  applied: withDefault(bool, false),
  effort: withDefault(nullable(str), null),
  /** Why a requested level was not applied, e.g. `provider_rejected_parameter`. */
  reason: withDefault(nullable(str), null),
  text: withDefault(nullable(str), null),
  text_truncated: withDefault(bool, false),
  tokens: withDefault(nullable(int), null),
})
export type ReasoningRecord = Infer<typeof reasoningRecord>
const NO_REASONING: ReasoningRecord = { requested: "off", applied: false, effort: null, reason: null, text: null, text_truncated: false, tokens: null }

/** `ai.compare` is legacy: Compare Models was removed, but stored comparisons are still listed and must stay loadable. */
export const AI_KINDS = ["ai.explain", "ai.chat", "ai.compare"] as const
export const analysis = obj({
  id: str,
  investigation_id: nullable(str),
  kind: str,
  status: str,
  evidence_digest: nullable(str),
  context_digest: withDefault(nullable(str), null),
  provider_id: withDefault(nullable(str), null),
  provider_name: withDefault(nullable(str), null),
  locality: withDefault(nullable(str), null),
  model: nullable(str),
  mode: withDefault(nullable(str), null),
  prompt_version: withDefault(nullable(str), null),
  config_digest: withDefault(nullable(str), null),
  cached: withDefault(bool, false),
  cache_source_id: withDefault(nullable(str), null),
  reasoning: withDefault(reasoningRecord, NO_REASONING),
  usage: withDefault(
    nullable(
      obj({
        input_tokens: nullable(int),
        output_tokens: nullable(int),
        cost: nullable(num),
        price_known: withDefault(bool, false),
        estimated: withDefault(bool, false),
        attempts: withDefault(nullable(int), null),
      }),
    ),
    null,
  ),
  /** Kind-specific: Verdict (ai.explain), ChatAnswer (ai.chat); legacy ai.compare summaries are not interpreted. Parsed by `analysisResult`. */
  result: withDefault(unknownValue, null),
  failure: withDefault(nullable(obj({ code: str, message: withDefault(str, "") })), null),
  validation: withDefault(
    nullable(
      obj({
        ignored_keys: withDefault(strs, []),
        defaulted: withDefault(strs, []),
        rejected: withDefault(arr(obj({ path: withDefault(str, ""), reason: withDefault(str, ""), refs: withDefault(strs, []) })), []),
        proposal: withDefault(unknownValue, null),
      }),
    ),
    null,
  ),
  transfer: withDefault(
    nullable(
      obj({
        locality: withDefault(nullable(str), null),
        redacted: withDefault(bool, false),
        payload_digest: withDefault(nullable(str), null),
        fields_sent_count: withDefault(nullable(int), null),
        approval_id: withDefault(nullable(str), null),
        sent: withDefault(bool, false),
      }),
    ),
    null,
  ),
  limitations,
  job_id: withDefault(nullable(str), null),
  created_at: str,
})
export type Analysis = Infer<typeof analysis>

export type AnalysisResult =
  | { kind: "verdict"; value: Verdict }
  | { kind: "chat"; value: ChatAnswer }
  | { kind: "none" }
  | { kind: "invalid"; error: string }

/** Validates `analysis.result` for its kind; invalid model output is reported, never rendered as a verdict. */
export function analysisResult(a: Pick<Analysis, "kind" | "result">): AnalysisResult {
  if (a.result === null || a.result === undefined) return { kind: "none" }
  try {
    if (a.kind === "ai.chat") return { kind: "chat", value: parse(chatAnswer, a.result, "$.result") }
    if (a.kind === "ai.compare") return { kind: "none" }
    return { kind: "verdict", value: parse(verdict, a.result, "$.result") }
  } catch (e) {
    if (e instanceof InvalidResponseError) return { kind: "invalid", error: e.message }
    throw e
  }
}

export const chatMessage = obj({
  id: str,
  investigation_id: str,
  role: oneOf(["user", "assistant"] as const),
  status: str,
  job_id: withDefault(nullable(str), null),
  analysis_id: withDefault(nullable(str), null),
  provider_id: withDefault(nullable(str), null),
  model: withDefault(nullable(str), null),
  in_reply_to: withDefault(nullable(str), null),
  error: withDefault(nullable(obj({ code: str, message: withDefault(str, "") })), null),
  created_at: str,
  updated_at: withDefault(nullable(str), null),
  content: optional(str),
  /** Assistant answers; validated at render with `chatAnswer`. */
  answer: withDefault(unknownValue, null),
  limitations,
  /** Reasoning of the analysis that answered (assistant messages only). */
  reasoning: withDefault(nullable(reasoningRecord), null),
})
export type ChatMessage = Infer<typeof chatMessage>
export const chatAccepted = obj({ job, estimate: withDefault(unknownValue, null), message_id: str })

const usageRow = {
  calls: int,
  input_tokens: withDefault(nullable(int), null),
  output_tokens: withDefault(nullable(int), null),
  cost: nullable(num),
  currency: withDefault(str, "USD"),
  cost_complete: bool,
  unknown_price_calls: int,
  failed_calls: int,
}
export const usage = obj({
  since: withDefault(nullable(str), null),
  totals: obj({ ...usageRow, cache_hits: withDefault(int, 0) }),
  items: arr(obj({ ...usageRow, provider_id: withDefault(nullable(str), null), provider_name: withDefault(nullable(str), null), locality: withDefault(nullable(str), null), model: withDefault(nullable(str), null) })),
  limitations,
})
export type Usage = Infer<typeof usage>

// ---------------------------------------------------------------- Intel (Agent 3, docs/api/intel.md §3)

/** Indicator types the UI offers for lookup: evidence yields the first four; `text` is a typed web-search query. */
export const INDICATOR_TYPES = ["sha256", "domain", "ip", "url", "text"] as const
export type IndicatorType = (typeof INDICATOR_TYPES)[number]
export interface Indicator {
  type: IndicatorType
  value: string
}

export const intelProvider = obj({
  id: str,
  name: str,
  locality: withDefault(str, "remote"),
  endpoint_host: withDefault(nullable(str), null),
  /** Server values include `text` (general_search), so this is not narrowed. */
  indicator_types: strs,
  requires_credential: withDefault(bool, false),
  terms_note: withDefault(str, ""),
  enabled: bool,
  has_credential: bool,
  configured: bool,
  available: withDefault(bool, true),
  reason: withDefault(nullable(str), null),
  ttl_s: withDefault(nullable(int), null),
  ttl_by_type: withDefault(record(int), {}),
})
export type IntelProvider = Infer<typeof intelProvider>

export const RESEARCH_ITEM_STATUSES = ["ok", "not_found", "rate_limited", "unconfigured", "error", "cached", "stale", "unsupported"] as const
const researchIndicator = obj({ type: str, value: str, derived_from: withDefault(nullable(str), null) })
const itemError = withDefault(nullable(obj({ code: str, message: withDefault(str, ""), reason: withDefault(nullable(str), null) })), null)
export const researchItem = obj({
  indicator: researchIndicator,
  provider: str,
  status: oneOf(RESEARCH_ITEM_STATUSES),
  cached_status: withDefault(nullable(str), null),
  assessment: withDefault(nullable(str), null),
  fetched_at: withDefault(nullable(str), null),
  expires_at: withDefault(nullable(str), null),
  stale: withDefault(bool, false),
  summary: withDefault(unknownValue, {}),
  source_ids: withDefault(strs, []),
  error: itemError,
  retry_after_s: withDefault(nullable(num), null),
  cache_fallback: withDefault(bool, false),
  evidence_id: withDefault(nullable(str), null),
})
export type ResearchItem = Infer<typeof researchItem>

const claimant = obj({ provider: str, source_ids: withDefault(strs, []), fetched_at: withDefault(nullable(str), null), stale: withDefault(bool, false) })
export const contradiction = obj({
  indicator: researchIndicator,
  kind: withDefault(str, ""),
  flagged_by: withDefault(arr(claimant), []),
  not_flagged_by: withDefault(arr(claimant), []),
  note: withDefault(str, ""),
})
export type Contradiction = Infer<typeof contradiction>

export const research = obj({
  id: str,
  status: str,
  investigation_id: withDefault(nullable(str), null),
  job_id: withDefault(nullable(str), null),
  approval_id: withDefault(nullable(str), null),
  items: arr(researchItem),
  contradictions: withDefault(arr(contradiction), []),
  limitations,
  error: withDefault(nullable(obj({ code: str, message: withDefault(str, "") })), null),
  created_at: withDefault(nullable(str), null),
  finished_at: withDefault(nullable(str), null),
})
export type Research = Infer<typeof research>
export const researchAccepted = obj({ job, estimate: withDefault(unknownValue, null), research_id: str })

export const AGENT_RUN_STATES = ["queued", "running", "completed", "failed", "cancelled", "interrupted"] as const
export const agentRun = obj({
  id: str,
  investigation_id: withDefault(nullable(str), null),
  task: str,
  status: oneOf(AGENT_RUN_STATES),
  job_id: withDefault(nullable(str), null),
  output: withDefault(str, ""),
  exit_code: withDefault(nullable(int), null),
  error: withDefault(nullable(str), null),
  created_at: str,
  updated_at: str,
  finished_at: withDefault(nullable(str), null),
})
export type AgentRun = Infer<typeof agentRun>
export const agentRunAccepted = obj({ job, run_id: str })

// ---------------------------------------------------------------- home network inventory (sentinel/lan)
export const LAN_CAPTURE = ["camera", "camera_or_microphone", "microphone", "none", "unknown"] as const
export const LAN_SEVERITY = ["info", "low", "med", "high"] as const
export const lanClassification = obj({ capture: oneOf(LAN_CAPTURE), severity: oneOf(LAN_SEVERITY), reasons: arr(str) })
export const lanDevice = obj({
  id: str,
  mac: str,
  oui: str,
  name: nullable(str),
  notes: withDefault(str, ""),
  hostname: nullable(str),
  ip: str,
  online: bool,
  is_self: bool,
  is_gateway: bool,
  randomized: bool,
  new: bool,
  open_ports: arr(int),
  vendor: nullable(str),
  vendor_status: oneOf(["found", "not_found", "not_looked_up", "randomized"] as const),
  classification: lanClassification,
  first_seen: str,
  last_seen: str,
})
export type LanDevice = Infer<typeof lanDevice>
export const LAN_SCAN_STATES = ["queued", "running", "completed", "failed", "cancelled", "interrupted"] as const
export const lanScan = obj({
  id: str,
  status: oneOf(LAN_SCAN_STATES),
  job_id: nullable(str),
  subnet: nullable(str),
  interface: withDefault(record(unknownValue), {}),
  device_count: int,
  new_count: int,
  error: nullable(str),
  created_at: str,
  finished_at: nullable(str),
})
export type LanScan = Infer<typeof lanScan>
export const lanScanAccepted = obj({ job, scan_id: str })
export const lanVendorsPending = obj({ ouis: arr(str), outbound_enabled: bool })
export type LanVendorsPending = Infer<typeof lanVendorsPending>

export const intelSource = obj({
  id: str,
  provider: str,
  url: withDefault(nullable(str), null),
  title: withDefault(nullable(str), null),
  retrieved_at: withDefault(nullable(str), null),
  published_at: withDefault(nullable(str), null),
  excerpt: withDefault(nullable(str), null),
  digest: withDefault(nullable(str), null),
  trust_class: withDefault(str, "external_claim"),
  evidence_refs: withDefault(strs, []),
  limitations,
})
export type IntelSource = Infer<typeof intelSource>

/** `details` of the 403 `approval_required` answer to `POST /analysis/research` (exactly what would be sent). */
export const intelApprovalNeeded = obj({
  action: str,
  target: record(unknownValue),
  params: record(unknownValue),
  preview: withDefault(unknownValue, {}),
})
export type IntelApprovalNeeded = Infer<typeof intelApprovalNeeded>
export const intelPreview = obj({
  summary: withDefault(str, ""),
  requests: withDefault(
    arr(
      obj({
        provider: str,
        provider_name: withDefault(nullable(str), null),
        host: withDefault(str, ""),
        method: withDefault(str, ""),
        url: withDefault(str, ""),
        sends: withDefault(unknownValue, null),
        form_fields: withDefault(unknownValue, {}),
        headers: withDefault(strs, []),
      }),
    ),
    [],
  ),
  local_lookups: withDefault(arr(obj({ provider: str, indicator: withDefault(unknownValue, null) })), []),
  not_sent: withDefault(arr(obj({ provider: str, indicator: withDefault(unknownValue, null), reason: withDefault(str, "") })), []),
  never_sent: withDefault(strs, []),
  redirects: withDefault(nullable(str), null),
  outbound_enabled: withDefault(nullable(bool), null),
  limitations,
})
export type IntelPreview = Infer<typeof intelPreview>

// ---------------------------------------------------------------- Static (Agent 4, docs/api/static.md §1)

export const STATIC_STATUSES = ["completed", "partial", "malformed", "unsupported", "failed"] as const
export type StaticStatus = (typeof STATIC_STATUSES)[number]
export const SIGNATURE_STATUSES = ["valid", "invalid", "unsigned", "unverified", "error"] as const

const staticError = withDefault(nullable(obj({ code: str, message: withDefault(str, "") })), null)

export const staticSection = obj({
  name: str,
  virtual_address: withDefault(nullable(int), null),
  virtual_size: int,
  raw_offset: withDefault(nullable(int), null),
  raw_size: int,
  entropy: nullable(num),
  characteristics: withDefault(strs, []),
})

export const staticPe = obj({
  pe_type: withDefault(nullable(str), null),
  machine: nullable(str),
  arch: nullable(str),
  timestamp: withDefault(nullable(str), null),
  subsystem: nullable(str),
  is_dll: nullable(bool),
  characteristics: withDefault(strs, []),
  dll_characteristics: withDefault(strs, []),
  entry_point: withDefault(unknownValue, null),
  entry_section: withDefault(nullable(str), null),
  image_base: withDefault(unknownValue, null),
  linker_version: withDefault(nullable(str), null),
  sections: arr(staticSection),
  import_count: nullable(int),
  import_dll_count: withDefault(nullable(int), null),
  imports_truncated: withDefault(bool, false),
  export_count: nullable(int),
  export_name: withDefault(nullable(str), null),
  overlay_size: nullable(int),
  resources: withDefault(
    nullable(obj({ count: int, types: strs, version_info: withDefault(nullable(record(unknownValue)), null), manifest: withDefault(nullable(record(unknownValue)), null) })),
    null,
  ),
  tls: withDefault(nullable(obj({ present: withDefault(bool, false), callbacks: withDefault(nullable(int), null) })), null),
  dotnet: withDefault(bool, false),
  debug: withDefault(nullable(obj({ pdb: withDefault(nullable(str), null) })), null),
  anomalies: withDefault(arr(unknownValue), []),
})
export type StaticPe = Infer<typeof staticPe>

const staticIndicator = obj({ type: str, value: str, count: withDefault(int, 1), first_offset: withDefault(nullable(int), null), scope: withDefault(nullable(str), null) })
export type StaticIndicator = Infer<typeof staticIndicator>

export const staticSignature = obj({
  status: oneOf(SIGNATURE_STATUSES),
  raw_status: withDefault(nullable(str), null),
  status_message: withDefault(nullable(str), null),
  signature_type: withDefault(nullable(str), null),
  is_os_binary: withDefault(nullable(bool), null),
  signer: withDefault(nullable(unknownValue), null),
  timestamped: withDefault(nullable(bool), null),
  observed_at: withDefault(nullable(str), null),
  tool: withDefault(nullable(str), null),
  limitations,
})
export type StaticSignature = Infer<typeof staticSignature>

export const installTimeEstimate = obj({
  value: nullable(str),
  confidence: withDefault(nullable(str), null),
  basis: withDefault(nullable(str), null),
  limitations,
})

export const staticTool = obj({
  id: str,
  name: withDefault(str, ""),
  version: withDefault(nullable(str), null),
  status: str,
  reason: withDefault(nullable(str), null),
  duration_s: withDefault(nullable(num), null),
  findings: withDefault(unknownValue, null),
  limitations,
})

export const staticResult = obj({
  id: withDefault(nullable(str), null),
  artifact_id: str,
  sha256: str,
  level: str,
  status: oneOf(STATIC_STATUSES),
  format: str,
  artifact_status: withDefault(str, "valid"),
  cached: withDefault(bool, false),
  file: withDefault(nullable(obj({ size: withDefault(nullable(int), null), entropy: withDefault(nullable(num), null) })), null),
  pe: nullable(staticPe),
  signature: nullable(staticSignature),
  file_times: withDefault(
    nullable(obj({ modified: withDefault(nullable(str), null), created: withDefault(nullable(str), null), install_time_estimate: withDefault(nullable(installTimeEstimate), null) })),
    null,
  ),
  packing: withDefault(
    nullable(obj({ suspected: nullable(bool), confidence: withDefault(nullable(str), null), reasons: withDefault(strs, []), limitations })),
    null,
  ),
  imports_summary: withDefault(nullable(obj({ count: int, dll_count: int, truncated: withDefault(bool, false) })), null),
  strings_summary: withDefault(nullable(obj({ stored: int, seen: int, truncated: withDefault(bool, false), by_kind: withDefault(record(int), {}) })), null),
  indicators: withDefault(arr(staticIndicator), []),
  indicators_truncated: withDefault(bool, false),
  capability_count: withDefault(nullable(int), null),
  tools: withDefault(arr(staticTool), []),
  error: staticError,
  evidence_refs: withDefault(strs, []),
  limitations,
  analyzed_at: withDefault(nullable(str), null),
  created_at: str,
})
export type StaticResult = Infer<typeof staticResult>

export const STRING_KINDS = ["url", "ip", "domain", "path", "registry", "plain"] as const
export const STRING_ENCODINGS = ["ascii", "utf16le", "floss_decoded", "floss_stack", "floss_tight"] as const
export const staticString = obj({
  offset: nullable(int),
  encoding: str,
  kind: oneOf(STRING_KINDS),
  value: str,
  length: withDefault(nullable(int), null),
  truncated: withDefault(bool, false),
})
export type StaticString = Infer<typeof staticString>
export const staticImport = obj({ dll: str, name: withDefault(nullable(str), null), ordinal: withDefault(nullable(int), null), delay_load: withDefault(bool, false) })
export type StaticImport = Infer<typeof staticImport>
export const CAPABILITY_CATEGORIES = [
  "injection",
  "keyboard_monitoring",
  "screen_capture",
  "cryptography",
  "persistence",
  "network",
  "credential_access",
  "process_creation",
  "privilege",
] as const
export const capability = obj({
  id: str,
  category: str,
  name: str,
  basis: oneOf(["imported", "referenced", "inferred", "observed"] as const),
  confidence: oneOf(CONFIDENCE),
  evidence: withDefault(arr(obj({ type: str, value: str })), []),
  description: withDefault(str, ""),
  source: withDefault(str, "sentinel.static"),
})
export type Capability = Infer<typeof capability>

export const TOOL_STATUSES = ["unconfigured", "configured", "ok", "error", "changed", "missing"] as const
export const tool = obj({
  id: str,
  name: str,
  description: withDefault(str, ""),
  configured: bool,
  available: bool,
  version: nullable(str),
  status: str,
  reason: withDefault(nullable(str), null),
  path: withDefault(nullable(str), null),
  sha256: withDefault(nullable(str), null),
  requires_rules: withDefault(bool, false),
  rules_dir: withDefault(nullable(str), null),
  configured_at: withDefault(nullable(str), null),
  checked_at: withDefault(nullable(str), null),
  limitations,
})
export type Tool = Infer<typeof tool>

// ---------------------------------------------------------------- Rules (Agent 5, docs/api/rules.md §2)

export const PROPOSAL_STATUSES = ["pending", "previewed", "accepted", "rejected", "expired", "rolled_back", "unsupported"] as const
export type ProposalStatus = (typeof PROPOSAL_STATUSES)[number]

const fieldError = obj({ path: withDefault(str, ""), code: str, message: withDefault(str, "") })

export const ruleInfo = obj({
  id: str,
  scope: withDefault(str, ""),
  module: withDefault(nullable(str), null),
  severity: str,
  description: withDefault(str, ""),
  source: withDefault(str, ""),
  exceptable: withDefault(bool, false),
  not_exceptable_reason: withDefault(nullable(str), null),
  identity: withDefault(nullable(str), null),
})
export type RuleInfo = Infer<typeof ruleInfo>

export const ruleSemantics = obj({
  before: str,
  after: str,
  effect: withDefault(nullable(str), null),
  baseline_severity: withDefault(nullable(str), null),
  new_severity: withDefault(nullable(str), null),
  condition: withDefault(unknownValue, null),
})
export type RuleSemantics = Infer<typeof ruleSemantics>

export const proposalRecord = obj({
  id: str,
  /** Opaque digest string (not a counter). */
  revision: str,
  status: oneOf(PROPOSAL_STATUSES),
  type: withDefault(str, ""),
  /** Stored proposal. Unsupported proposals do not follow the ledger Proposal shape, so this stays opaque. */
  proposal: unknownValue,
  source: withDefault(nullable(obj({ kind: str, analysis_id: withDefault(nullable(str), null) })), null),
  validation: obj({ ok: bool, errors: withDefault(arr(fieldError), []) }),
  verification: withDefault(
    obj({
      verified: withDefault(bool, false),
      method: withDefault(nullable(str), null),
      label: withDefault(nullable(str), null),
      artifact_id: withDefault(nullable(str), null),
      at: withDefault(nullable(str), null),
    }),
    { verified: false, method: null, label: null, artifact_id: null, at: null },
  ),
  rule: withDefault(nullable(ruleInfo), null),
  baseline_severity: withDefault(nullable(str), null),
  semantics: withDefault(nullable(ruleSemantics), null),
  investigation_id: withDefault(nullable(str), null),
  evidence_refs: withDefault(strs, []),
  rule_revision: withDefault(nullable(str), null),
  exception_id: withDefault(nullable(str), null),
  decision: withDefault(nullable(obj({ reason: withDefault(nullable(str), null), decided_at: withDefault(nullable(str), null) })), null),
  created_at: str,
  updated_at: withDefault(nullable(str), null),
  expires_at: nullable(str),
  limitations,
})
export type ProposalRecord = Infer<typeof proposalRecord>

const phaseCounts = withDefault(obj({ current: int, historical: int }), { current: 0, historical: 0 })
const previewExample = obj({
  phase: str,
  source: withDefault(str, ""),
  label: withDefault(str, ""),
  rule_id: withDefault(str, ""),
  flag: withDefault(nullable(obj({ sev: str, why: str })), null),
  status: str,
  path: withDefault(nullable(str), null),
  effect: withDefault(nullable(str), null),
  reason: withDefault(nullable(str), null),
})
export type PreviewExample = Infer<typeof previewExample>

export const rulePreview = obj({
  id: str,
  proposal_id: withDefault(nullable(str), null),
  proposal_revision: str,
  rule_revision: str,
  affected: obj({
    current: int,
    historical: int,
    examples: withDefault(arr(previewExample), []),
    already_excluded: phaseCounts,
    unverifiable: phaseCounts,
    not_matching: phaseCounts,
    unverifiable_examples: withDefault(arr(previewExample), []),
  }),
  semantics: ruleSemantics,
  limitations,
  created_at: withDefault(nullable(str), null),
  expires_at: str,
})
export type RulePreview = Infer<typeof rulePreview>
export const previewEnvelope = obj({ preview: rulePreview })

export const ruleException = obj({
  id: str,
  status: str,
  effective: withDefault(bool, false),
  type: withDefault(str, ""),
  rule_id: str,
  rule: withDefault(nullable(obj({ id: str, severity: withDefault(str, ""), description: withDefault(str, ""), scope: withDefault(str, "") })), null),
  match: obj({ sha256: str, path: withDefault(nullable(str), null), signer: withDefault(nullable(str), null) }),
  baseline_severity: withDefault(nullable(str), null),
  new_severity: withDefault(nullable(str), null),
  proposal_id: withDefault(nullable(str), null),
  preview_id: withDefault(nullable(str), null),
  approval_id: withDefault(nullable(str), null),
  investigation_id: withDefault(nullable(str), null),
  created_at: str,
  expires_at: nullable(str),
  ended_at: withDefault(nullable(str), null),
  end_reason: withDefault(nullable(str), null),
  rollback_approval_id: withDefault(nullable(str), null),
  limitations,
})
export type RuleException = Infer<typeof ruleException>
export const acceptResult = obj({ proposal: proposalRecord, exception: ruleException })
export const rollbackResult = obj({ exception: ruleException })

// ---------------------------------------------------------------- Deep analysis (Agent 6, docs/api/deep.md)

const optStr = withDefault(nullable(str), null)
const optInt = withDefault(nullable(int), null)
const flagList = withDefault(arr(arr(str)), [] as string[][])

export const DEEP_TOOL_STATUSES = ["unconfigured", "ok", "changed", "missing"] as const
export const deepTool = obj({
  id: str,
  name: str,
  description: withDefault(str, ""),
  configured: bool,
  available: bool,
  version: optStr,
  release: optStr,
  status: oneOf(DEEP_TOOL_STATUSES),
  reason: optStr,
  path: optStr,
  headless_path: optStr,
  pin_digest: optStr,
  configured_at: optStr,
  checked_at: optStr,
  limitations,
})
export type DeepTool = Infer<typeof deepTool>

export const DEEP_RUN_STATUSES = ["completed", "partial", "cancelled", "blocked", "failed"] as const
export type DeepRunStatus = (typeof DEEP_RUN_STATUSES)[number]
const deepToolRef = withDefault(nullable(obj({ id: str, version: optStr })), null)

export const decompilation = obj({
  id: str,
  artifact_id: str,
  sha256: str,
  status: oneOf(DEEP_RUN_STATUSES),
  cached: withDefault(bool, false),
  data_id: optStr,
  tool: deepToolRef,
  program: withDefault(unknownValue, null),
  function_count: withDefault(int, 0),
  pseudocode_count: withDefault(int, 0),
  truncated: withDefault(bool, false),
  run: withDefault(nullable(obj({ exit_code: optInt, duration_s: withDefault(nullable(num), null), timed_out: withDefault(bool, false), contained: withDefault(nullable(bool), null) })), null),
  error: withDefault(unknownValue, null),
  evidence_refs: withDefault(strs, []),
  investigation_id: optStr,
  job_id: optStr,
  limitations,
  created_at: str,
})
export type Decompilation = Infer<typeof decompilation>

const deepFunctionFields = {
  id: str,
  name: str,
  address: str,
  size: optInt,
  is_thunk: withDefault(bool, false),
  xrefs_in: withDefault(int, 0),
  xrefs_out: withDefault(int, 0),
  capability_links: withDefault(strs, []),
  capability_ids: withDefault(strs, []),
  has_pseudocode: withDefault(bool, false),
  imports: withDefault(strs, []),
}
export const deepFunction = obj(deepFunctionFields)
export type DeepFunction = Infer<typeof deepFunction>
export const functionsPage = obj({
  items: arr(deepFunction),
  page: pageInfo,
  decompilation_id: str,
  status: oneOf(DEEP_RUN_STATUSES),
  tool: deepToolRef,
  truncated: withDefault(bool, false),
})
export type FunctionsPage = Infer<typeof functionsPage>
const fnRef = obj({ id: optStr, name: optStr, address: str })
export const functionDetail = obj({
  ...deepFunctionFields,
  signature: optStr,
  pseudocode: optStr,
  pseudocode_truncated: withDefault(bool, false),
  calls: withDefault(arr(fnRef), []),
  called_by: withDefault(arr(fnRef), []),
  strings: withDefault(arr(unknownValue), []),
  decompilation_id: str,
  status: oneOf(DEEP_RUN_STATUSES),
  limitations,
})
export type FunctionDetail = Infer<typeof functionDetail>
export const shareResult = obj({ evidence, pseudocode_included: withDefault(strs, []) })

export const REFERENCE_ARCHES = ["x86", "x64", "arm64", "arm", "ia64", "any", "unknown"] as const
export const REFERENCE_CHANNELS = ["stable", "lts", "esr", "beta", "preview", "dev", "nightly", "canary", "insider", "other", "unknown"] as const
export const reference = obj({
  id: str,
  artifact_id: str,
  sha256: str,
  artifact_status: withDefault(str, "valid"),
  display_name: withDefault(str, ""),
  provenance: obj({
    vendor: str,
    product: str,
    version: str,
    arch: str,
    channel: str,
    source_note: withDefault(str, ""),
    retrieval: withDefault(str, "manual"),
    asserted_by: withDefault(str, "user"),
    sha256_verified: withDefault(bool, false),
  }),
  signature: withDefault(nullable(obj({ status: str, signer: optStr, signature_type: optStr, timestamped: withDefault(bool, false), status_message: optStr })), null),
  registered_at: str,
  limitations,
})
export type Reference = Infer<typeof reference>

export const COMPARABILITY = ["high", "medium", "low", "none"] as const
const counted = { artifact_count: withDefault(int, 0), reference_count: withDefault(int, 0) }
const capChange = obj({ category: str, name: str, basis: withDefault(str, "") })
export const comparisonMetrics = obj({
  hashes: optional(obj({ artifact_sha256: str, reference_sha256: str, identical: bool, artifact_size: optInt, reference_size: optInt })),
  metadata: optional(record(obj({ artifact: unknownValue, reference: unknownValue, same: bool }))),
  sections: optional(
    obj({
      ...counted,
      added: withDefault(strs, []),
      removed: withDefault(strs, []),
      changed: withDefault(arr(obj({ name: str, raw_size: withDefault(unknownValue, null), virtual_size: withDefault(unknownValue, null), entropy: withDefault(unknownValue, null) })), []),
    }),
  ),
  imports: optional(obj({ ...counted, added_count: withDefault(int, 0), removed_count: withDefault(int, 0), added: withDefault(strs, []), removed: withDefault(strs, []), truncated: withDefault(bool, false) })),
  exports: optional(obj({ ...counted, added: withDefault(strs, []), removed: withDefault(strs, []), truncated: withDefault(bool, false) })),
  strings: optional(
    obj({
      ...counted,
      added_count: withDefault(int, 0),
      removed_count: withDefault(int, 0),
      common_count: withDefault(int, 0),
      added_notable: withDefault(arr(obj({ kind: str, value: str })), []),
      new_indicators: withDefault(arr(obj({ type: str, value: str })), []),
    }),
  ),
  resources: optional(unknownValue),
  capabilities: optional(obj({ ...counted, added: withDefault(arr(capChange), []), removed: withDefault(arr(capChange), []) })),
  signature: optional(obj({ artifact: withDefault(nullable(obj({ status: str, signer: optStr })), null), reference: withDefault(nullable(obj({ status: str, signer: optStr })), null), same: bool })),
  functions: optional(
    obj({
      status: str,
      reason: optStr,
      matched: optInt,
      artifact_total: optInt,
      reference_total: optInt,
      denominator: optInt,
      similarity: withDefault(nullable(num), null),
      identical: optInt,
      changed_count: optInt,
      changed: withDefault(arr(obj({ name: optStr, artifact_id: optStr, reference_id: optStr, size: withDefault(unknownValue, null) })), []),
      artifact_only: optInt,
      reference_only: optInt,
      new_functions_with_capabilities: optInt,
      matching: withDefault(str, ""),
      denominator_definition: withDefault(str, ""),
    }),
  ),
})
export type ComparisonMetrics = Infer<typeof comparisonMetrics>
export const securityChange = obj({ kind: str, category: optStr, description: str, evidence: withDefault(arr(obj({ type: str, value: str })), []) })
export type SecurityChange = Infer<typeof securityChange>
export const comparison = obj({
  id: str,
  artifact_id: str,
  reference_id: str,
  artifact_sha256: str,
  reference_sha256: str,
  status: oneOf(DEEP_RUN_STATUSES),
  cached: withDefault(bool, false),
  comparability: withDefault(nullable(oneOf(COMPARABILITY)), null),
  reasons: withDefault(strs, []),
  metrics: withDefault(comparisonMetrics, {}),
  security_relevant_changes: withDefault(arr(securityChange), []),
  inputs: withDefault(unknownValue, null),
  error: withDefault(unknownValue, null),
  evidence_refs: withDefault(strs, []),
  investigation_id: optStr,
  job_id: optStr,
  limitations,
  created_at: str,
})
export type Comparison = Infer<typeof comparison>

// ---------------------------------------------------------------- Sandbox (Agent 7, docs/api/sandbox.md)

/** Machine-readable hint the UI turns into a button (backend `safety.fix`). */
export const FIX_ACTIONS = ["install_sandboxie", "start_services", "prepare_box", "accept_limits", "run_as_admin"] as const
export const sandboxFix = obj({ action: str, label: withDefault(str, ""), needs_admin: withDefault(bool, false) })
export type SandboxFix = Infer<typeof sandboxFix>
export const sandboxCheck = obj({ id: str, status: str, detail: withDefault(str, ""), critical: optional(bool), fix: optional(nullable(sandboxFix)) })
export type SandboxCheck = Infer<typeof sandboxCheck>
/** One live readiness step: installed → engine_running → box_ready → limits_accepted (+ `policy` when the owner disabled starting). */
export const sandboxStep = obj({ id: str, title: withDefault(str, ""), status: str, detail: withDefault(str, ""), fix: optional(nullable(sandboxFix)) })
export type SandboxStep = Infer<typeof sandboxStep>
export const BACKEND_STATUSES = ["unavailable", "not_supported", "needs_setup", "disabled", "ready"] as const
export const sandboxBackend = obj({
  id: str,
  name: str,
  installed: bool,
  version: optStr,
  status: oneOf(BACKEND_STATUSES),
  execution_enabled: bool,
  execution_blocker: optStr,
  execution_fix: optional(nullable(sandboxFix)),
  readiness: withDefault(obj({ ready: bool, steps: arr(sandboxStep) }), { ready: false, steps: [] }),
  isolation_model: str,
  production: withDefault(bool, true),
  network_policy: withDefault(str, "off"),
  coverage: withDefault(record(str), {}),
  checks: withDefault(arr(sandboxCheck), []),
  details: withDefault(record(unknownValue), {}),
  limitations,
})
export type SandboxBackend = Infer<typeof sandboxBackend>
const availability = obj({ available: bool, reason: optStr })
export const sandboxStatus = obj({
  execution: obj({ available: bool, reason: optStr, fix: optional(nullable(sandboxFix)) }),
  /** The backend that can run files, with its live setup checklist (null when no backend can run files). */
  setup: withDefault(nullable(obj({ backend_id: str, name: withDefault(str, ""), ready: bool, steps: arr(sandboxStep), setup_steps: withDefault(strs, []) })), null),
  network_policy: str,
  simulated_internet: withDefault(nullable(availability), null),
  public_internet: withDefault(nullable(availability), null),
  limitations: withDefault(strs, []),
  limits: obj({ min_duration_s: int, max_duration_s: int, preflight_ttl_s: withDefault(int, 600), timeout_behaviors: withDefault(strs, ["stop_session"]) }),
  backends: withDefault(strs, []),
  sessions: obj({ by_state: withDefault(record(int), {}), active: withDefault(int, 0), unreconciled: withDefault(arr(unknownValue), []) }),
})
export type SandboxStatus = Infer<typeof sandboxStatus>
/** `POST /sandbox/setup/*`: HTTP 200 even when the step could not complete (`setup.ok` false + a plain message). */
export const sandboxSetupResult = obj({
  setup: obj({ backend_id: str, step: str, ok: bool, message: withDefault(str, ""), needs_admin: withDefault(bool, false) }),
  status: sandboxStatus,
})
export type SandboxSetupResult = Infer<typeof sandboxSetupResult>
export const preflight = obj({
  id: str,
  backend_id: str,
  artifact_id: str,
  artifact_sha256: str,
  config_digest: str,
  checks: arr(sandboxCheck),
  result: oneOf(["ready", "blocked"] as const),
  blockers: withDefault(strs, []),
  created_at: str,
  expires_at: str,
  limitations,
})
export type Preflight = Infer<typeof preflight>
export const preflightEnvelope = obj({ preflight })
export const SESSION_STATES = [
  "prepared",
  "awaiting_approval",
  "starting",
  "running",
  "stopping",
  "stopped",
  "timed_out",
  "failed",
  "interrupted",
  "blocked",
  "cleanup_pending",
  "cleaned",
] as const
export type SessionState = (typeof SESSION_STATES)[number]
export const sandboxSession = obj({
  id: str,
  state: oneOf(SESSION_STATES),
  state_reason: optStr,
  backend_id: str,
  preflight_id: str,
  artifact_id: str,
  artifact_sha256: str,
  config_digest: str,
  investigation_id: optStr,
  duration_s: int,
  timeout_behavior: str,
  network: str,
  blockers: withDefault(strs, []),
  created_at: str,
  updated_at: str,
  started_at: optStr,
  deadline_at: optStr,
  ended_at: optStr,
  reconciled_at: optStr,
  requires_reconciliation: withDefault(bool, false),
  execution_enabled: bool,
  telemetry: withDefault(obj({ events: int, gaps: int }), { events: 0, gaps: 0 }),
  report_id: optStr,
  report_evidence_id: optStr,
  limitations,
  transitions: withDefault(arr(obj({ from: optStr, to: str, reason: optStr, actor: withDefault(str, ""), at: str })), []),
})
export type SandboxSession = Infer<typeof sandboxSession>
export const sandboxEvent = obj({
  id: str,
  seq: int,
  at: optStr,
  at_quality: withDefault(str, "collected"),
  collected_at: optStr,
  kind: str,
  category: str,
  status: str,
  source: withDefault(record(unknownValue), {}),
  process: withDefault(nullable(record(unknownValue)), null),
  target: withDefault(record(unknownValue), {}),
  detail: withDefault(str, ""),
  untrusted: withDefault(bool, true),
})
export type SandboxEvent = Infer<typeof sandboxEvent>
export const sandboxGap = obj({ id: optStr, category: str, reason: str, detail: withDefault(str, ""), lost_count: optInt, from: optStr, to: optStr })
export type SandboxGap = Infer<typeof sandboxGap>
export const sandboxEventsPage = obj({
  items: arr(sandboxEvent),
  page: pageInfo,
  after: int,
  next_after: int,
  session: obj({ id: str, state: str }),
  terminal: bool,
  coverage: withDefault(record(str), {}),
  gaps: withDefault(arr(sandboxGap), []),
  limitations,
})
export type SandboxEventsPage = Infer<typeof sandboxEventsPage>
export const sandboxReport = obj({
  id: optStr,
  final: bool,
  session_id: str,
  backend_id: str,
  artifact_id: str,
  artifact_sha256: str,
  state: str,
  executed: bool,
  network_policy: str,
  window: withDefault(nullable(obj({ started_at: optStr, ended_at: optStr, duration_s: withDefault(nullable(num), null) })), null),
  generated_at: str,
  observation: obj({ complete: bool, warning: optStr }),
  interpretation: str,
  warnings: withDefault(strs, []),
  summary: obj({ events_total: optInt, by_category: withDefault(record(record(int)), {}) }),
  highlights: withDefault(arr(obj({ kind: str, summary: str, values: withDefault(arr(obj({ value: str, count: int })), []), event_ids: withDefault(strs, []) })), []),
  coverage: withDefault(record(str), {}),
  gaps: withDefault(arr(sandboxGap), []),
  risk: obj({ level: str, factors: withDefault(arr(obj({ text: str, event_ids: withDefault(strs, []) })), []) }),
  escalation: obj({ recommended: bool, recommendation: withDefault(str, ""), reasons: withDefault(strs, []) }),
  simulated_internet: withDefault(nullable(availability), null),
  limitations,
  evidence_id: optStr,
  digest: optStr,
})
export type SandboxReport = Infer<typeof sandboxReport>
export const sandboxReportEnvelope = obj({ report: sandboxReport, session: obj({ id: str, state: str }) })

// ---------------------------------------------------------------- History (Agent 9, docs/api/history.md)

export const AT_QUALITIES = ["observed", "collected", "estimated", "missing"] as const
export const historyIdentity = obj({
  type: str,
  key: optStr,
  quality: optStr,
  pid: optInt,
  created_utc: optStr,
  name: optional(nullable(str)),
  path: optional(nullable(str)),
  sha256: withDefault(strs, []),
})
export type HistoryIdentity = Infer<typeof historyIdentity>
export const timelineItem = obj({
  id: str,
  at: optStr,
  at_quality: withDefault(str, "missing"),
  kind: str,
  source: withDefault(str, ""),
  summary: withDefault(str, ""),
  evidence_ref: optStr,
  history_ref: optStr,
  process: withDefault(nullable(obj({ pid: optInt, created: optStr })), null),
  relation: optStr,
  correlation: withDefault(obj({ basis: withDefault(str, ""), note: optStr, delta_s: withDefault(nullable(num), null) }), { basis: "", note: null, delta_s: null }),
  trust_class: optStr,
  duplicates: withDefault(arr(unknownValue), []),
  superseded_by: optStr,
})
export type TimelineItem = Infer<typeof timelineItem>
export const timelineGap = obj({ from: str, to: str, reason: str })
export const timeline = obj({
  investigation_id: str,
  identity: withDefault(nullable(historyIdentity), null),
  items: arr(timelineItem),
  gaps: withDefault(arr(timelineGap), []),
  page: pageInfo,
  limitations,
})
export type Timeline = Infer<typeof timeline>

export const FP_DECISIONS = ["false_positive", "true_positive", "benign_expected", "needs_more_info", "inconclusive"] as const
export type FpDecision = (typeof FP_DECISIONS)[number]
export const fpReview = obj({
  id: str,
  seq: int,
  investigation_id: optStr,
  subject: withDefault(record(unknownValue), {}),
  rule_id: optStr,
  decision: oneOf(FP_DECISIONS),
  note: withDefault(str, ""),
  evidence_refs: withDefault(strs, []),
  supersedes: optStr,
  actor: withDefault(str, "user"),
  created_at: str,
})
export type FpReview = Infer<typeof fpReview>

export const replayRulesResult = obj({
  evidence_id: str,
  kind: str,
  original: flagList,
  replayed: flagList,
  added: flagList,
  removed: flagList,
  status: str,
  notes: withDefault(strs, []),
})
export const replayRulesComparison = obj({ counts: withDefault(record(int), {}), changed_evidence: withDefault(arr(unknownValue), []), all_same: bool })
const verdictPair = withDefault(nullable(obj({ verdict: optStr, confidence: optStr })), null)
export const replayAiComparison = obj({
  verdict_same: withDefault(nullable(bool), null),
  confidence_same: withDefault(nullable(bool), null),
  model_same: withDefault(nullable(bool), null),
  evidence_same: withDefault(nullable(bool), null),
  prompt_same: withDefault(nullable(bool), null),
  cached: withDefault(nullable(bool), null),
  from: verdictPair,
  to: verdictPair,
})
export const replay = obj({
  id: str,
  investigation_id: str,
  mode: oneOf(["rules", "ai"] as const),
  status: str,
  job_id: optStr,
  original: withDefault(record(unknownValue), {}),
  replayed: withDefault(nullable(record(unknownValue)), null),
  comparison: withDefault(nullable(record(unknownValue)), null),
  versions: withDefault(record(unknownValue), {}),
  limitations,
  created_at: str,
  completed_at: optStr,
  executed_anything: withDefault(bool, false),
})
export type Replay = Infer<typeof replay>
export const replayAccepted = obj({ job, estimate: withDefault(unknownValue, null), replay })

export const watchHit = obj({
  id: str,
  seq: int,
  watchlist_id: str,
  at: str,
  subject_type: str,
  subject_key: str,
  summary: withDefault(str, ""),
  data: withDefault(record(unknownValue), {}),
  retroactive: withDefault(bool, false),
})
export type WatchHit = Infer<typeof watchHit>
export const watchHitsPage = obj({ items: arr(watchHit), page: pageInfo, next_after: int })
export const WATCH_KINDS = ["sha256", "path", "name", "ip", "host", "port", "signer"] as const
export const watchlist = obj({
  id: str,
  name: str,
  kind: str,
  value: str,
  note: withDefault(str, ""),
  created_at: str,
  deleted_at: optStr,
  status: str,
  hits: withDefault(int, 0),
  last_hit_at: optStr,
  notification: withDefault(str, ""),
  retroactive_hits: optional(int),
})
export type Watchlist = Infer<typeof watchlist>

const optText = optional(nullable(str))
export const history = obj({
  investigation_id: str,
  identity: withDefault(nullable(historyIdentity), null),
  first_seen: optStr,
  last_seen: optStr,
  recorded: withDefault(bool, false),
  ended_at: optStr,
  file: withDefault(nullable(obj({ path: optStr, first_seen: optStr, last_seen: optStr, identities: withDefault(int, 0) })), null),
  versions: withDefault(arr(obj({ path: optText, sha256: optText, source: optText, signer: optText, first_seen: optText, last_seen: optText, at: optText, kind: optText, summary: optText })), []),
  hash_changes: withDefault(arr(obj({ id: str, at: optStr, at_quality: withDefault(str, ""), kind: str, summary: withDefault(str, ""), data: withDefault(record(unknownValue), {}) })), []),
  pid_reuse: withDefault(arr(obj({ key: str, name: optStr, created_utc: optStr, first_seen: optStr, last_seen: optStr, note: withDefault(str, "") })), []),
  rule_events: withDefault(arr(obj({ id: str, at: optStr, type: str, rule_id: optStr, sha256: optStr, basis: withDefault(str, "") })), []),
  fp_reviews: withDefault(arr(fpReview), []),
  replays: withDefault(arr(replay), []),
  watch_hits: withDefault(arr(watchHit), []),
  limitations,
})
export type History = Infer<typeof history>

export const graphNode = obj({ id: str, type: str, label: str, props: withDefault(record(unknownValue), {}) })
export type GraphNode = Infer<typeof graphNode>
export const graphEdge = obj({
  id: str,
  from: str,
  to: str,
  type: str,
  provenance: withDefault(obj({ source: withDefault(str, ""), detail: optStr }), { source: "", detail: null }),
  observed_at: optStr,
  certainty: str,
  props: optional(record(unknownValue)),
})
export type GraphEdge = Infer<typeof graphEdge>
export const graph = obj({ root: str, depth: int, limit: int, nodes: arr(graphNode), edges: arr(graphEdge), truncated: bool, limitations })
export type Graph = Infer<typeof graph>

export const BASELINE_SCOPES = ["executables", "services", "scheduled_tasks", "autoruns", "signatures", "network"] as const
export const baseline = obj({
  id: str,
  name: str,
  version: int,
  status: oneOf(["draft", "approved", "superseded"] as const),
  scope: withDefault(strs, []),
  window_days: int,
  item_count: withDefault(int, 0),
  counts: withDefault(record(int), {}),
  digest: str,
  notes: withDefault(str, ""),
  created_at: str,
  approved_at: optStr,
  approval_id: optStr,
  superseded_by: optStr,
  trusted: withDefault(bool, false),
  effect: withDefault(str, ""),
  approval_action: optStr,
  limitations,
})
export type Baseline = Infer<typeof baseline>
export const baselineItem = obj({ key: str, scope: withDefault(str, ""), label: withDefault(str, ""), attrs: withDefault(record(unknownValue), {}) })
export type BaselineItem = Infer<typeof baselineItem>
export const baselineComparison = obj({
  id: str,
  baseline_id: str,
  baseline_name: withDefault(str, ""),
  baseline_version: withDefault(int, 0),
  baseline_status: withDefault(str, ""),
  window_days: int,
  generated_at: str,
  counts: withDefault(record(int), {}),
  added: withDefault(arr(baselineItem), []),
  removed: withDefault(arr(baselineItem), []),
  changed: withDefault(arr(obj({ key: str, scope: withDefault(str, ""), label: withDefault(str, ""), changes: withDefault(arr(obj({ field: str, kind: str, before: withDefault(unknownValue, null), after: withDefault(unknownValue, null) })), []) })), []),
  not_rechecked: withDefault(arr(baselineItem), []),
  stale_exclusions: withDefault(
    arr(obj({ type: str, id: str, kind: optStr, value: withDefault(unknownValue, null), module: optStr, status: str, last_matched_at: optStr, reason: withDefault(str, "") })),
    [],
  ),
  truncated: withDefault(bool, false),
  sources: withDefault(record(unknownValue), {}),
  evidence_id: optStr,
  limitations,
})
export type BaselineComparison = Infer<typeof baselineComparison>

export const detector = obj({
  id: str,
  kind: withDefault(str, ""),
  name: withDefault(str, ""),
  status: str,
  reason: optStr,
  last_observed_at: optional(nullable(str)),
  coverage_ratio: optional(nullable(num)),
  covered_seconds: optional(nullable(num)),
  window_hours: optional(nullable(num)),
  intervals: optional(nullable(int)),
  gaps: optional(arr(obj({ from: str, to: str, seconds: withDefault(nullable(num), null) }))),
  errors: optional(nullable(int)),
  last_error: optional(unknownValue),
  recorder: optional(nullable(record(unknownValue))),
  processes: optional(nullable(int)),
  without_signature: optional(nullable(int)),
  last_finished_at: optional(nullable(str)),
  last_success_at: optional(nullable(str)),
  ran_elevated: optional(nullable(bool)),
  items: optional(nullable(int)),
  items_truncated: optional(bool),
  runs_recorded: optional(nullable(int)),
  recent: optional(arr(obj({ finished_at: optStr, status: str, flag_counts: withDefault(record(int), {}) }))),
})
export type Detector = Infer<typeof detector>
export const detectorHealth = obj({ detectors: arr(detector), hooks: obj({ live: bool, module: bool }), generated_at: optStr, limitations })
export type DetectorHealth = Infer<typeof detectorHealth>

export const storage = obj({
  database: obj({ size_bytes: int, wal_bytes: withDefault(int, 0), free_pages_bytes: withDefault(int, 0), note: optStr }),
  disk: obj({ total_bytes: optInt, free_bytes: optInt }),
  tables: arr(obj({ name: str, rows: int, oldest: optStr, newest: optStr, cleanup: str })),
  retention: obj({ days: int, setting: str, cutoff: str, eligible: withDefault(record(int), {}) }),
  cleanup: obj({ route: str, approval_action: str, approval_request: approvalRequest }),
  generated_at: optStr,
  limitations,
})
export type Storage = Infer<typeof storage>
export const cleanupResult = obj({ cutoff: str, deleted: withDefault(record(int), {}), total: int, completed_at: str })
export type CleanupResult = Infer<typeof cleanupResult>

export const EXPORT_FORMATS = ["md", "json", "html"] as const
export type ExportFormat = (typeof EXPORT_FORMATS)[number]
export const exportResult = obj({
  id: str,
  filename: str,
  media_type: str,
  content: str,
  size: int,
  sha256: str,
  include_raw: bool,
  redacted: bool,
  created_at: str,
  limitations,
})
export type ExportResult = Infer<typeof exportResult>

// ---------------------------------------------------------------- triage (docs/api/triage.md)

export const HIT_SOURCES = ["process", "connection", "scan_module", "artifact", "file"] as const
export type HitSource = (typeof HIT_SOURCES)[number]

/** What a search hit points at: the first four are `POST /investigations` targets as given; `file` and `folder` need a step first. */
export type HitTarget =
  | { type: "process"; pid: number; start?: string }
  | { type: "connection"; pid: number; proto?: "tcp" | "udp"; la?: string; lp?: number; ra?: string; rp?: number }
  | { type: "finding"; module: string; key: string }
  | { type: "artifact"; artifact_id: string }
  | { type: "file"; path: string }
  | { type: "folder"; path: string }

/** Only `type` is checked here; the server validates the rest when the target is used. */
const hitTarget: Check<HitTarget> = (v, p) => {
  obj({ type: oneOf(["process", "connection", "finding", "artifact", "file", "folder"] as const) })(v, p)
  return v as HitTarget
}

export const searchHit = obj({
  id: str,
  source: oneOf(HIT_SOURCES),
  kind: str,
  title: str,
  detail: withDefault(str, ""),
  matched: withDefault(strs, [] as string[]),
  score: int,
  severity: withDefault(nullable(oneOf(SEVERITIES)), null),
  target: nullable(hitTarget),
  file_path: optStr,
  artifact_id: optStr,
  created_at: str,
})
export type SearchHit = Infer<typeof searchHit>

export const searchHitsPage = obj({
  items: arr(searchHit),
  page: pageInfo,
  job: withDefault(nullable(job), null),
  source_counts: withDefault(record(int), {}),
  limitations,
})
export type SearchHitsPage = Infer<typeof searchHitsPage>

export const FILE_KINDS = ["pe", "script", "archive", "elf", "other"] as const
export const FILE_BANDS = ["high", "medium", "low", "none"] as const
export type FileBand = (typeof FILE_BANDS)[number]
export const FILE_SORTS = ["score", "path", "size", "kind", "name"] as const
export type FileSort = (typeof FILE_SORTS)[number]

export const triageFactor = obj({ id: str, points: int, label: str, evidence: withDefault(record(unknownValue), {}) })
export type TriageFactor = Infer<typeof triageFactor>

export const folderFile = obj({
  id: str,
  path: str,
  rel_path: str,
  name: str,
  kind: oneOf(FILE_KINDS),
  size: int,
  modified: optStr,
  sha256: optStr,
  artifact_id: optStr,
  status: str,
  score: int,
  band: oneOf(FILE_BANDS),
  factors: arr(triageFactor),
  analysis: withDefault(unknownValue, null),
  note: optStr,
  evidence_id: optStr,
})
export type FolderFile = Infer<typeof folderFile>

export const folderFilesPage = obj({
  items: arr(folderFile),
  page: pageInfo,
  job: withDefault(nullable(job), null),
  band_counts: withDefault(record(int), {}),
  limitations,
})
export type FolderFilesPage = Infer<typeof folderFilesPage>

/** `POST /investigations/search|folder` -> 202: the new investigation and the job that fills it. */
export const triageStarted = obj({ investigation: investigation, job, estimate: withDefault(unknownValue, null) })
export type TriageStarted = Infer<typeof triageStarted>

export const termsPreview = obj({
  terms: arr(obj({ kind: str, value: str })),
  dropped: withDefault(int, 0),
  max_terms: withDefault(int, 12),
  limitations,
})
export type TermsPreview = Infer<typeof termsPreview>

// ---------------------------------------------------------------- MCP server (docs/api/mcp.md)

export const MCP_TIERS = ["read_only", "investigation", "remediation"] as const
export type McpTier = (typeof MCP_TIERS)[number]
export const MCP_PROFILE_LABEL: Record<McpTier, string> = { read_only: "Read only", investigation: "Investigation", remediation: "Remediation" }

const mcpClient = obj({
  name: str,
  version: nullable(str),
  transport: oneOf(["stdio", "http"] as const),
  session_id: nullable(str),
  first_seen: str,
  last_seen: str,
  calls: int,
})
export const mcpStatus = obj({
  enabled: bool,
  sdk: obj({ installed: bool, version: nullable(str) }),
  profile: oneOf(MCP_TIERS),
  agent_profile: oneOf(MCP_TIERS),
  transports: obj({
    stdio: obj({ seen: bool, last_seen: nullable(str), pid: nullable(int) }),
    http: obj({
      enabled: bool,
      port: int,
      running: bool,
      pid: nullable(int),
      started_at: nullable(str),
      uptime_s: nullable(int),
      url: str,
      last_seen: nullable(str),
      reason: nullable(str),
    }),
  }),
  counts: obj({ calls_24h: int, errors_24h: int, denied_24h: int, pending: int }),
  clients: arr(mcpClient),
  startup_note: withDefault(nullable(str), null),
})
export type McpStatus = Infer<typeof mcpStatus>

export const mcpTool = obj({
  name: str,
  tier: oneOf(MCP_TIERS),
  title: str,
  description: str,
  long_running: bool,
  timeout_s: int,
  needs_approval: nullable(str),
  effective: obj({ allowed: bool, reason: nullable(str) }),
  disabled: bool,
  remediation_enabled: bool,
})
export type McpTool = Infer<typeof mcpTool>
export const mcpTools = obj({
  items: arr(mcpTool),
  enabled: bool,
  profile: oneOf(MCP_TIERS),
  agent_profile: oneOf(MCP_TIERS),
})

const mcpSnippet = obj({ label: str, language: str, text: str, target: str, note: withDefault(str, "") })
export const mcpConnection = obj({
  python: str,
  script: str,
  root: str,
  sentinel_port: int,
  stdio: obj({ command: str, args: arr(str), cwd: str, env: record(str) }),
  http: obj({ enabled: bool, port: int, url: str, token: nullable(str), token_set: bool, reason: nullable(str) }),
  snippets: obj({ omp: arr(mcpSnippet), claude_code: arr(mcpSnippet), codex: arr(mcpSnippet), generic: arr(mcpSnippet) }),
})
export type McpConnection = Infer<typeof mcpConnection>

export const MCP_CALL_STATUSES = ["running", "ok", "error", "denied", "approval_required", "cancelled", "timeout", "interrupted"] as const
export const mcpCall = obj({
  id: str,
  ts: str,
  client_name: str,
  client_version: nullable(str),
  transport: str,
  session_id: nullable(str),
  tool: str,
  tier: nullable(str),
  profile: nullable(str),
  status: oneOf(MCP_CALL_STATUSES),
  args: withDefault(unknownValue, {}),
  result_preview: nullable(str),
  summary: nullable(str),
  error_code: nullable(str),
  duration_ms: nullable(int),
  finished_at: nullable(str),
})
export type McpCall = Infer<typeof mcpCall>

export const mcpEvent = obj({ id: int, ts: str, level: oneOf(["info", "warn", "error"] as const), source: str, message: str })
export type McpEvent = Infer<typeof mcpEvent>

export const mcpPending = obj({
  id: str,
  tool: str,
  tier: nullable(str),
  title: str,
  args: withDefault(unknownValue, {}),
  args_digest: str,
  approval_request: withDefault(nullable(approvalRequest), null),
  approval_id: nullable(str),
  status: oneOf(["pending", "approved", "denied", "consumed", "expired"] as const),
  client_name: str,
  created_at: str,
  decided_at: nullable(str),
  consumed_at: nullable(str),
  expires_at: nullable(str),
})
export type McpPending = Infer<typeof mcpPending>

export const mcpTestStep = obj({ name: str, ok: bool, ms: num, detail: withDefault(str, "") })
export const mcpTestResult = obj({
  ok: bool,
  steps: arr(mcpTestStep),
  tools_listed: withDefault(nullable(int), null),
  tool_result_preview: withDefault(nullable(str), null),
})
export type McpTestResult = Infer<typeof mcpTestResult>
