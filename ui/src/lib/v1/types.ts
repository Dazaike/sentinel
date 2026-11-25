/**
 * v1 contract shapes as runtime checks + inferred types.
 * Foundation shapes: docs/api/foundation.md (frozen). AI / intel / static / rules: LEDGER §8 (frozen names;
 * owners may add fields, which these checks ignore).
 */
import {
  anyOf,
  arr,
  bool,
  fraction,
  int,
  nullable,
  num,
  obj,
  oneOf,
  optional,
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
export const TARGET_TYPES = ["process", "connection", "finding", "artifact"] as const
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

// ---------------------------------------------------------------- AI (Agent 2)

export const LOCALITIES = ["local", "cloud"] as const
export type Locality = (typeof LOCALITIES)[number]

export const aiProvider = obj({
  id: str,
  name: str,
  kind: str,
  locality: oneOf(LOCALITIES),
  endpoint_host: withDefault(str, ""),
  enabled: bool,
  has_credential: bool,
  default_model: nullable(str),
  models: nullable(strs),
  pricing: obj({ input_per_mtok: nullable(num), output_per_mtok: nullable(num), currency: withDefault(str, "USD") }),
  limits: obj({ timeout_s: nullable(num), max_output_tokens: nullable(int) }),
})
export type AiProvider = Infer<typeof aiProvider>

export const transferPreview = obj({
  payload_digest: str,
  fields_sent: strs,
  fields_redacted: strs,
  preview_text: str,
})
export type TransferPreview = Infer<typeof transferPreview>

export const estimate = obj({
  input_tokens: nullable(int),
  output_tokens: nullable(int),
  cost: nullable(num),
  price_known: bool,
  currency: withDefault(str, "USD"),
  seconds: nullable(num),
  locality: oneOf(LOCALITIES),
  requires_approval: bool,
  approval_action: nullable(str),
  transfer_preview: nullable(transferPreview),
})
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

export const analysis = obj({
  id: str,
  investigation_id: nullable(str),
  kind: str,
  evidence_digest: nullable(str),
  provider_id: withDefault(nullable(str), null),
  model: nullable(str),
  prompt_version: withDefault(nullable(str), null),
  config_digest: withDefault(nullable(str), null),
  cached: withDefault(bool, false),
  usage: withDefault(
    nullable(obj({ input_tokens: nullable(int), output_tokens: nullable(int), cost: nullable(num), price_known: withDefault(bool, false) })),
    null,
  ),
  result: withDefault(nullable(verdict), null),
  status: str,
  limitations,
  created_at: str,
})
export type Analysis = Infer<typeof analysis>

// ---------------------------------------------------------------- Intel (Agent 3)

export const INDICATOR_TYPES = ["sha256", "domain", "ip", "url"] as const
export type IndicatorType = (typeof INDICATOR_TYPES)[number]
export interface Indicator {
  type: IndicatorType
  value: string
}

export const intelProvider = obj({
  id: str,
  name: str,
  indicator_types: arr(oneOf(INDICATOR_TYPES)),
  configured: bool,
  has_credential: bool,
  enabled: bool,
  ttl_s: nullable(int),
  terms_note: withDefault(str, ""),
})
export type IntelProvider = Infer<typeof intelProvider>

export const RESEARCH_ITEM_STATUSES = ["ok", "not_found", "rate_limited", "unconfigured", "error", "cached", "stale"] as const
export const research = obj({
  id: str,
  status: str,
  items: arr(
    obj({
      indicator: obj({ type: oneOf(INDICATOR_TYPES), value: str }),
      provider: str,
      status: oneOf(RESEARCH_ITEM_STATUSES),
      fetched_at: nullable(str),
      expires_at: nullable(str),
      stale: bool,
      summary: withDefault(unknownValue, {}),
      source_ids: withDefault(strs, []),
    }),
  ),
  contradictions: withDefault(arr(unknownValue), []),
  limitations,
})
export type Research = Infer<typeof research>

export const intelSource = obj({
  id: str,
  provider: str,
  url: nullable(str),
  title: withDefault(nullable(str), null),
  retrieved_at: nullable(str),
  published_at: withDefault(nullable(str), null),
  excerpt: withDefault(nullable(str), null),
  digest: withDefault(nullable(str), null),
  trust_class: withDefault(str, "external_claim"),
  evidence_refs: withDefault(strs, []),
})
export type IntelSource = Infer<typeof intelSource>

// ---------------------------------------------------------------- Static (Agent 4)

export const staticResult = obj({
  artifact_id: str,
  sha256: str,
  level: str,
  status: str,
  format: str,
  pe: nullable(
    obj({
      machine: nullable(str),
      arch: nullable(str),
      timestamp: withDefault(unknownValue, null),
      subsystem: nullable(str),
      is_dll: nullable(bool),
      entry_point: withDefault(unknownValue, null),
      image_base: withDefault(unknownValue, null),
      sections: arr(obj({ name: str, virtual_size: int, raw_size: int, entropy: nullable(num), characteristics: withDefault(strs, []) })),
      import_count: nullable(int),
      export_count: nullable(int),
      overlay_size: nullable(int),
      resources: withDefault(nullable(obj({ count: int, types: strs })), null),
    }),
  ),
  signature: nullable(
    obj({ status: oneOf(["valid", "invalid", "unsigned", "unverified", "error"] as const), signer: nullable(str), limitations }),
  ),
  packing: withDefault(nullable(obj({ suspected: bool, reasons: strs })), null),
  tools: withDefault(arr(obj({ id: str, version: nullable(str), status: str })), []),
  limitations,
  created_at: str,
})
export type StaticResult = Infer<typeof staticResult>

export const STRING_KINDS = ["url", "ip", "domain", "path", "registry", "plain"] as const
export const staticString = obj({ offset: int, encoding: str, kind: oneOf(STRING_KINDS), value: str })
export type StaticString = Infer<typeof staticString>
export const staticImport = obj({ dll: str, name: optional(nullable(str)), ordinal: optional(nullable(int)) })
export type StaticImport = Infer<typeof staticImport>
export const capability = obj({
  id: str,
  category: str,
  name: str,
  basis: oneOf(["imported", "referenced", "inferred", "observed"] as const),
  confidence: oneOf(CONFIDENCE),
  evidence: withDefault(arr(obj({ type: str, value: str })), []),
  description: withDefault(str, ""),
})
export type Capability = Infer<typeof capability>

export const tool = obj({ id: str, name: str, configured: bool, available: bool, version: nullable(str), status: str, reason: withDefault(nullable(str), null) })
export type Tool = Infer<typeof tool>

// ---------------------------------------------------------------- Rules (Agent 5)

export const PROPOSAL_STATUSES = ["pending", "previewed", "accepted", "rejected", "expired", "rolled_back", "unsupported"] as const
export type ProposalStatus = (typeof PROPOSAL_STATUSES)[number]

export const proposalRecord = obj({
  id: str,
  revision: int,
  status: oneOf(PROPOSAL_STATUSES),
  proposal,
  validation: obj({ ok: bool, errors: withDefault(arr(obj({ code: str, message: str })), []) }),
  created_at: str,
  expires_at: nullable(str),
  source: withDefault(unknownValue, null),
})
export type ProposalRecord = Infer<typeof proposalRecord>

export const rulePreview = obj({
  id: str,
  proposal_revision: int,
  rule_revision: anyOf(int, str),
  affected: obj({ current: int, historical: int, examples: withDefault(arr(unknownValue), []) }),
  semantics: obj({ before: unknownValue, after: unknownValue }),
  limitations,
  expires_at: str,
})
export type RulePreview = Infer<typeof rulePreview>
export const previewEnvelope = obj({ preview: rulePreview })

export const ruleException = obj({
  id: str,
  proposal_id: withDefault(nullable(str), null),
  rule_id: withDefault(nullable(str), null),
  status: withDefault(str, "active"),
  created_at: withDefault(nullable(str), null),
  expires_at: withDefault(nullable(str), null),
  rolled_back_at: withDefault(nullable(str), null),
})
export type RuleException = Infer<typeof ruleException>
