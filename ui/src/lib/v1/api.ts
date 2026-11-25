/** Typed endpoint wrappers. Every call validates the response; see types.ts for the contract source of each shape. */
import { v1, type V1Client } from "./client"
import * as T from "./types"
import { arr, obj, record, str, unknownValue, withDefault } from "./validate"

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

// ---------------------------------------------------------------- AI (Agent 2)

export interface ProviderInput {
  id?: string
  name: string
  kind: "openai_compatible"
  /** Required on create; omitted on update to keep the stored endpoint. */
  endpoint?: string
  enabled: boolean
  default_model: string | null
  pricing: { input_per_mtok: number | null; output_per_mtok: number | null; currency: "USD" }
  limits: { timeout_s: number | null; max_output_tokens: number | null }
  /** Write-only. Sent once, never read back, never stored in the browser. */
  api_key?: string
}

export const listProviders = (o: Sig = {}, client?: V1Client) => c(client).get("/providers", T.items(T.aiProvider), o)
export const saveProvider = (p: ProviderInput, client?: V1Client) => c(client).post("/providers", p, T.aiProvider)
export const deleteProvider = (id: string, client?: V1Client) =>
  c(client).post(`/providers/${encodeURIComponent(id)}/delete`, {}, withDefault(unknownValue, null))
export const testProvider = (id: string, client?: V1Client) => c(client).post(`/providers/${encodeURIComponent(id)}/test`, {}, T.accepted)
export const discoverModels = (id: string, client?: V1Client) => c(client).get(`/providers/${encodeURIComponent(id)}/models`, T.accepted)

export interface EstimateRequest {
  investigation_id: string
  provider_id: string
  model: string
  mode: "quick" | "deep"
}
export const estimateAnalysis = (req: EstimateRequest, o: Sig = {}, client?: V1Client) => c(client).post("/analysis/estimate", req, T.estimateEnvelope, o)

export interface ExplainRequest {
  investigation_id: string
  provider_id: string
  model: string
  approval_id?: string
  budget: { max_cost?: number; max_tokens?: number }
}
export const explain = (req: ExplainRequest, client?: V1Client) => c(client).post("/analysis/explain", req, T.accepted)
export const getAnalysis = (id: string, o: Sig = {}, client?: V1Client) => c(client).get(`/analysis/${encodeURIComponent(id)}`, T.analysis, o)

// ---------------------------------------------------------------- intel (Agent 3)

export const listIntelProviders = (o: Sig = {}, client?: V1Client) => c(client).get("/intelligence/providers", T.items(T.intelProvider), o)
export const configureIntelProvider = (id: string, body: { enabled: boolean; api_key?: string }, client?: V1Client) =>
  c(client).post(`/intelligence/providers/${encodeURIComponent(id)}/config`, body, withDefault(unknownValue, null))
export interface ResearchRequest {
  investigation_id?: string
  indicators: T.Indicator[]
  providers: string[]
  force_refresh: boolean
  approval_id: string
}
export const startResearch = (req: ResearchRequest, client?: V1Client) => c(client).post("/analysis/research", req, T.accepted)
export const getResearch = (id: string, o: Sig = {}, client?: V1Client) => c(client).get(`/analysis/research/${encodeURIComponent(id)}`, T.research, o)
export const getIntelSource = (id: string, o: Sig = {}, client?: V1Client) => c(client).get(`/intelligence/sources/${encodeURIComponent(id)}`, T.intelSource, o)

// ---------------------------------------------------------------- static (Agent 4)

export const startStatic = (req: { artifact_id: string; level: "basic" | "advanced"; investigation_id?: string }, client?: V1Client) =>
  c(client).post("/analysis/static", req, T.accepted)
export const getStatic = (artifactId: string, o: Sig = {}, client?: V1Client) => c(client).get(`/artifacts/${encodeURIComponent(artifactId)}/static`, T.staticResult, o)
export const listStrings = (artifactId: string, q: PageQ & { q?: string; kind?: string }, o: Sig = {}, client?: V1Client) =>
  c(client).get(`/artifacts/${encodeURIComponent(artifactId)}/strings`, T.items(T.staticString), { ...o, query: q })
export const listImports = (artifactId: string, q: PageQ & { q?: string }, o: Sig = {}, client?: V1Client) =>
  c(client).get(`/artifacts/${encodeURIComponent(artifactId)}/imports`, T.items(T.staticImport), { ...o, query: q })
export const listCapabilities = (artifactId: string, o: Sig = {}, client?: V1Client) =>
  c(client).get(`/artifacts/${encodeURIComponent(artifactId)}/capabilities`, obj({ items: arr(T.capability) }), o)
export const listTools = (o: Sig = {}, client?: V1Client) => c(client).get("/tools", obj({ items: arr(T.tool) }), o)
export const configureTool = (id: string, path: string, client?: V1Client) =>
  c(client).post(`/tools/${encodeURIComponent(id)}/config`, { path }, withDefault(unknownValue, null))
export const testTool = (id: string, client?: V1Client) => c(client).post(`/tools/${encodeURIComponent(id)}/test`, {}, T.accepted)

// ---------------------------------------------------------------- rules (Agent 5)

export const listRules = (o: Sig = {}, client?: V1Client) =>
  c(client).get("/rules", obj({ revision: withDefault(unknownValue, null), items: arr(obj({ id: str, scope: str, severity: str, description: str, module: withDefault(unknownValue, null), source: withDefault(str, "") })) }), o)
export const listProposals = (q: PageQ & { status?: string }, o: Sig = {}, client?: V1Client) =>
  c(client).get("/rule-proposals", T.items(T.proposalRecord), { ...o, query: q })
export const submitProposal = (proposal: T.Proposal, source: { kind: "user" | "model"; analysis_id?: string }, client?: V1Client) =>
  c(client).post("/rule-proposals", { proposal, source }, T.proposalRecord)
export const previewProposal = (id: string, client?: V1Client) => c(client).post(`/rule-proposals/${encodeURIComponent(id)}/preview`, {}, T.previewEnvelope)
export const rejectProposal = (id: string, reason: string, client?: V1Client) =>
  c(client).post(`/rule-proposals/${encodeURIComponent(id)}/reject`, { reason }, T.proposalRecord)
export const listRuleExceptions = (o: Sig = {}, client?: V1Client) => c(client).get("/rule-exceptions", T.items(T.ruleException), o)

/** Shape-tolerant check for endpoints whose exact success body is owner-defined (accept/rollback). */
export const anyObject = withDefault(record(unknownValue), {})
