/** Typed endpoint wrappers. Every call validates the response; see types.ts for the contract source of each shape. */
import { v1, type V1Client } from "./client"
import * as T from "./types"
import { bool, obj, str } from "./validate"

type Sig = { signal?: AbortSignal }
type PageQ = { limit?: number; offset?: number }

const c = (client?: V1Client) => client ?? v1()

// ---------------------------------------------------------------- foundation

export const getFeatures = (o: Sig = {}, client?: V1Client) => c(client).get("/features", T.features, o)

export const getSettings = (o: Sig = {}, client?: V1Client) => c(client).get("/settings", T.settings, o)
export const setSetting = (key: string, value: unknown, expectedRevision?: number, client?: V1Client) =>
  c(client).post("/settings", { key, value, ...(expectedRevision === undefined ? {} : { expected_revision: expectedRevision }) }, T.settingSet)

export const listInvestigations = (q: PageQ & { status?: string; target_type?: string }, o: Sig = {}, client?: V1Client) =>
  c(client).get("/investigations", T.paged(T.investigation), { ...o, query: q })
export const getInvestigation = (id: string, o: Sig = {}, client?: V1Client) => c(client).get(`/investigations/${encodeURIComponent(id)}`, T.investigation, o)
export const createInvestigation = (target: T.InvestigationTarget, notes?: string, client?: V1Client) =>
  c(client).post("/investigations", notes ? { target, notes } : { target }, T.investigation)
export const updateInvestigation = (id: string, body: { status?: T.InvestigationStatus; notes?: string; expected_revision?: number }, client?: V1Client) =>
  c(client).post(`/investigations/${encodeURIComponent(id)}`, body, T.investigation)
export const listEvidence = (id: string, q: PageQ & { kind?: string }, o: Sig = {}, client?: V1Client) =>
  c(client).get(`/investigations/${encodeURIComponent(id)}/evidence`, T.paged(T.evidence), { ...o, query: q })

export const listJobs = (q: PageQ & { state?: string; type?: string; investigation_id?: string }, o: Sig = {}, client?: V1Client) =>
  c(client).get("/jobs", T.paged(T.job), { ...o, query: q })
export const getJob = (id: string, o: Sig = {}, client?: V1Client) => c(client).get(`/jobs/${encodeURIComponent(id)}`, T.job, o)
export const cancelJob = (id: string, client?: V1Client) => c(client).post(`/jobs/${encodeURIComponent(id)}/cancel`, {}, T.job)

export const listAudit = (q: PageQ & { category?: string; action?: string }, o: Sig = {}, client?: V1Client) =>
  c(client).get("/audit", T.paged(T.auditEvent), { ...o, query: q })

export const registerArtifact = (path: string, client?: V1Client) => c(client).post("/artifacts", { path }, T.artifact)
export const getArtifact = (id: string, o: Sig = {}, client?: V1Client) => c(client).get(`/artifacts/${encodeURIComponent(id)}`, T.artifact, o)

// ---------------------------------------------------------------- AI (Agent 2, docs/api/ai.md)

/** `POST /providers` body (schema `sentinel.ai.schemas.PROVIDER`, additionalProperties false; locality is derived). */
export interface ProviderInput {
  id?: string
  name?: string
  /** Required on create; omitted on update to keep the stored endpoint. */
  endpoint?: string
  default_model?: string | null
  timeout_s?: number
  max_output_tokens?: number
  /** null entries = unknown price. */
  pricing?: { input_per_mtok: number | null; output_per_mtok: number | null; currency: "USD" }
  enabled?: boolean
  json_mode?: boolean
  /** Write-only. Sent once, never read back, never stored in the browser. */
  api_key?: string
  clear_api_key?: boolean
}

export type Budget = { max_cost?: number | null; max_tokens?: number | null }
export type Mode = "quick" | "deep"
export interface CompareTarget {
  provider_id: string
  model?: string
}

export const listProviders = (o: Sig = {}, client?: V1Client) => c(client).get("/providers", T.items(T.aiProvider), o)
export const saveProvider = (p: ProviderInput, client?: V1Client) => c(client).post("/providers", p, T.aiProvider)
export const deleteProvider = (id: string, client?: V1Client) =>
  c(client).post(`/providers/${encodeURIComponent(id)}/delete`, {}, obj({ id: str, deleted: bool }))
export const testProvider = (id: string, client?: V1Client) => c(client).post(`/providers/${encodeURIComponent(id)}/test`, {}, T.accepted)
export const discoverModels = (id: string, client?: V1Client) => c(client).get(`/providers/${encodeURIComponent(id)}/models`, T.accepted)

/** `POST /analysis/estimate` (schema ESTIMATE). Chat needs `message`; compare needs `targets` and no provider_id. */
export interface EstimateRequest {
  investigation_id: string
  operation?: "explain" | "chat" | "compare"
  provider_id?: string
  model?: string
  mode?: Mode
  message?: string
  targets?: CompareTarget[]
  budget?: Budget
}
export const estimateAnalysis = (req: EstimateRequest, o: Sig = {}, client?: V1Client) => c(client).post("/analysis/estimate", req, T.estimateEnvelope, o)

export interface ExplainRequest {
  investigation_id: string
  provider_id: string
  model?: string
  mode?: Mode
  approval_id?: string
  budget?: Budget
}
export const explain = (req: ExplainRequest, client?: V1Client) => c(client).post("/analysis/explain", req, T.accepted)

export interface ChatRequest {
  message: string
  provider_id: string
  model?: string
  mode?: Mode
  approval_id?: string
  budget?: Budget
}
export const postChat = (investigationId: string, req: ChatRequest, client?: V1Client) =>
  c(client).post(`/investigations/${encodeURIComponent(investigationId)}/chat`, req, T.chatAccepted)
export const listChat = (investigationId: string, q: PageQ, o: Sig = {}, client?: V1Client) =>
  c(client).get(`/investigations/${encodeURIComponent(investigationId)}/chat`, T.paged(T.chatMessage), { ...o, query: q })

export interface CompareRequest {
  investigation_id: string
  targets: CompareTarget[]
  mode?: Mode
  approval_id?: string
  budget?: Budget
}
export const compareModels = (req: CompareRequest, client?: V1Client) => c(client).post("/analysis/compare-models", req, T.accepted)

export const getAnalysis = (id: string, o: Sig = {}, client?: V1Client) => c(client).get(`/analysis/${encodeURIComponent(id)}`, T.analysis, o)
export const listAnalyses = (q: PageQ & { investigation_id?: string; kind?: (typeof T.AI_KINDS)[number] }, o: Sig = {}, client?: V1Client) =>
  c(client).get("/analysis", T.paged(T.analysis), { ...o, query: q })
export const getUsage = (since: string | undefined, o: Sig = {}, client?: V1Client) => c(client).get("/usage", T.usage, { ...o, query: { since } })

// ---------------------------------------------------------------- intel (Agent 3, docs/api/intel.md)

export const listIntelProviders = (o: Sig = {}, client?: V1Client) => c(client).get("/intelligence/providers", T.items(T.intelProvider), o)
export const configureIntelProvider = (id: string, body: { enabled?: boolean; api_key?: string; clear_api_key?: boolean }, client?: V1Client) =>
  c(client).post(`/intelligence/providers/${encodeURIComponent(id)}/config`, body, T.intelProvider)
/** Without `approval_id`, remote lookups answer 403 `approval_required` whose details carry the exact preview. */
export interface ResearchRequest {
  investigation_id?: string
  indicators: T.Indicator[]
  providers: string[]
  force_refresh: boolean
  approval_id?: string
}
export const startResearch = (req: ResearchRequest, client?: V1Client) => c(client).post("/analysis/research", req, T.researchAccepted)
export const getResearch = (id: string, o: Sig = {}, client?: V1Client) => c(client).get(`/analysis/research/${encodeURIComponent(id)}`, T.research, o)
export const getIntelSource = (id: string, o: Sig = {}, client?: V1Client) => c(client).get(`/intelligence/sources/${encodeURIComponent(id)}`, T.intelSource, o)

// ---------------------------------------------------------------- static (Agent 4, docs/api/static.md)

export const startStatic = (req: { artifact_id: string; level: "basic" | "advanced"; investigation_id?: string }, client?: V1Client) =>
  c(client).post("/analysis/static", req, T.accepted)
/** Latest result in any status; 404 `not_found` when the artifact has never been analysed. */
export const getStatic = (artifactId: string, o: Sig = {}, client?: V1Client) => c(client).get(`/artifacts/${encodeURIComponent(artifactId)}/static`, T.staticResult, o)
export const listStrings = (artifactId: string, q: PageQ & { q?: string; kind?: string; encoding?: string }, o: Sig = {}, client?: V1Client) =>
  c(client).get(`/artifacts/${encodeURIComponent(artifactId)}/strings`, T.paged(T.staticString), { ...o, query: q })
export const listImports = (artifactId: string, q: PageQ & { q?: string }, o: Sig = {}, client?: V1Client) =>
  c(client).get(`/artifacts/${encodeURIComponent(artifactId)}/imports`, T.paged(T.staticImport), { ...o, query: q })
export const listCapabilities = (artifactId: string, q: PageQ & { category?: string; basis?: string }, o: Sig = {}, client?: V1Client) =>
  c(client).get(`/artifacts/${encodeURIComponent(artifactId)}/capabilities`, T.paged(T.capability), { ...o, query: q })
export const listTools = (o: Sig = {}, client?: V1Client) => c(client).get("/tools", T.paged(T.tool), o)
/** `path: null` unconfigures; YARA also needs `rules_dir`. Paths are validated server-side (§4 codes). */
export const configureTool = (id: string, body: { path: string | null; rules_dir?: string | null }, client?: V1Client) =>
  c(client).post(`/tools/${encodeURIComponent(id)}/config`, body, T.tool)
export const testTool = (id: string, client?: V1Client) => c(client).post(`/tools/${encodeURIComponent(id)}/test`, {}, T.accepted)

// ---------------------------------------------------------------- rules (Agent 5, docs/api/rules.md)

export const listProposals = (q: PageQ & { status?: string; investigation_id?: string }, o: Sig = {}, client?: V1Client) =>
  c(client).get("/rule-proposals", T.paged(T.proposalRecord), { ...o, query: q })
export const submitProposal = (proposal: T.Proposal, source: { kind: "user" | "model"; analysis_id?: string }, investigationId?: string, client?: V1Client) =>
  c(client).post("/rule-proposals", investigationId ? { proposal, source, investigation_id: investigationId } : { proposal, source }, T.proposalRecord)
export const previewProposal = (id: string, client?: V1Client) => c(client).post(`/rule-proposals/${encodeURIComponent(id)}/preview`, {}, T.previewEnvelope)
export const rejectProposal = (id: string, reason: string, client?: V1Client) =>
  c(client).post(`/rule-proposals/${encodeURIComponent(id)}/reject`, reason ? { reason } : {}, T.proposalRecord)
export const listRuleExceptions = (q: PageQ & { status?: string }, o: Sig = {}, client?: V1Client) =>
  c(client).get("/rule-exceptions", T.paged(T.ruleException), { ...o, query: q })
