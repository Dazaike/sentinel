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
/** Uploads a dropped or picked file (browsers hide real paths) to Sentinel's upload folder and registers it as an artifact. */
export const uploadArtifact = (file: File, o: Sig = {}, client?: V1Client) => c(client).upload("/artifacts/upload", file, T.artifact, { ...o, query: { name: file.name } })
export const getArtifact = (id: string, o: Sig = {}, client?: V1Client) => c(client).get(`/artifacts/${encodeURIComponent(id)}`, T.artifact, o)
/** Registered files, newest first (the sandbox lab's picker). */
export const listArtifacts = (q: PageQ, o: Sig = {}, client?: V1Client) => c(client).get("/artifacts", T.paged(T.artifact), { ...o, query: q })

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
/** Reasoning level (`off` sends nothing extra; the others are sent as `reasoning_effort`). */
export type Reasoning = T.ReasoningLevel

export const listProviders = (o: Sig = {}, client?: V1Client) => c(client).get("/providers", T.items(T.aiProvider), o)
export const saveProvider = (p: ProviderInput, client?: V1Client) => c(client).post("/providers", p, T.aiProvider)
export const deleteProvider = (id: string, client?: V1Client) =>
  c(client).post(`/providers/${encodeURIComponent(id)}/delete`, {}, obj({ id: str, deleted: bool }))
export const testProvider = (id: string, client?: V1Client) => c(client).post(`/providers/${encodeURIComponent(id)}/test`, {}, T.accepted)
/** `POST /providers/:id/models {}` -> 202 `ai.models` job: user-started discovery (the only call that contacts the provider). */
export const discoverModels = (id: string, client?: V1Client) => c(client).post(`/providers/${encodeURIComponent(id)}/models`, {}, T.accepted)
/** `GET /providers/:id/models` -> stored model IDs, `discovered_at`, `stale`; no network. */
export const getProviderModels = (id: string, o: Sig = {}, client?: V1Client) =>
  c(client).get(`/providers/${encodeURIComponent(id)}/models`, T.providerModels, o)

/** `POST /analysis/estimate` (schema ESTIMATE). Chat needs `message`. */
export interface EstimateRequest {
  investigation_id: string
  operation?: "explain" | "chat"
  provider_id?: string
  model?: string
  mode?: Mode
  reasoning?: Reasoning
  message?: string
  budget?: Budget
}
export const estimateAnalysis = (req: EstimateRequest, o: Sig = {}, client?: V1Client) => c(client).post("/analysis/estimate", req, T.estimateEnvelope, o)

export interface ExplainRequest {
  investigation_id: string
  provider_id: string
  model?: string
  mode?: Mode
  reasoning?: Reasoning
  approval_id?: string
  budget?: Budget
}
export const explain = (req: ExplainRequest, client?: V1Client) => c(client).post("/analysis/explain", req, T.accepted)

export interface ChatRequest {
  message: string
  provider_id: string
  model?: string
  mode?: Mode
  reasoning?: Reasoning
  approval_id?: string
  budget?: Budget
}
export const postChat = (investigationId: string, req: ChatRequest, client?: V1Client) =>
  c(client).post(`/investigations/${encodeURIComponent(investigationId)}/chat`, req, T.chatAccepted)
export const listChat = (investigationId: string, q: PageQ, o: Sig = {}, client?: V1Client) =>
  c(client).get(`/investigations/${encodeURIComponent(investigationId)}/chat`, T.paged(T.chatMessage), { ...o, query: q })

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

// ---------------------------------------------------------------- autonomous agent (docs/api/agent.md)
export const startAgentRun = (req: { task: string; investigation_id?: string }, client?: V1Client) => c(client).post("/agent/runs", req, T.agentRunAccepted)
export const listAgentRuns = (q: PageQ & { investigation_id?: string }, o: Sig = {}, client?: V1Client) =>
  c(client).get("/agent/runs", T.paged(T.agentRun), { ...o, query: q })
export const getAgentRun = (id: string, o: Sig = {}, client?: V1Client) => c(client).get(`/agent/runs/${encodeURIComponent(id)}`, T.agentRun, o)

// ---------------------------------------------------------------- home network inventory (sentinel/lan)
export const listLanDevices = (q: PageQ & { online?: boolean }, o: Sig = {}, client?: V1Client) =>
  c(client).get("/lan/devices", T.paged(T.lanDevice), { ...o, query: q })
export const startLanScan = (client?: V1Client) => c(client).post("/lan/scans", {}, T.lanScanAccepted)
export const listLanScans = (q: PageQ, o: Sig = {}, client?: V1Client) => c(client).get("/lan/scans", T.paged(T.lanScan), { ...o, query: q })
export const updateLanDevice = (id: string, body: { name?: string | null; notes?: string }, client?: V1Client) =>
  c(client).post(`/lan/devices/${encodeURIComponent(id)}`, body, T.lanDevice)
export const getLanVendorsPending = (o: Sig = {}, client?: V1Client) => c(client).get("/lan/vendors/pending", T.lanVendorsPending, o)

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

// ---------------------------------------------------------------- deep analysis (Agent 6, docs/api/deep.md)

export const listDeepTools = (o: Sig = {}, client?: V1Client) => c(client).get("/deep/tools", T.items(T.deepTool), o)
/** `path: null` unconfigures. Path codes as in deep.md §4. */
export const configureDeepTool = (id: string, path: string | null, client?: V1Client) => c(client).post(`/deep/tools/${encodeURIComponent(id)}/config`, { path }, T.deepTool)
/** Light job `deep.tool_test`: re-hashes the pinned files and re-reads the version; never executes. */
export const testDeepTool = (id: string, client?: V1Client) => c(client).post(`/deep/tools/${encodeURIComponent(id)}/test`, {}, T.accepted)
export const startDecompile = (req: { artifact_id: string; investigation_id?: string; max_functions?: number }, client?: V1Client) =>
  c(client).post("/analysis/decompile", req, T.accepted)
export const getDecompilation = (id: string, o: Sig = {}, client?: V1Client) => c(client).get(`/decompilations/${encodeURIComponent(id)}`, T.decompilation, o)
/** 404 `not_found` until a decompilation with data exists for the artifact. */
export const listFunctions = (artifactId: string, q: PageQ & { q?: string; capability?: string }, o: Sig = {}, client?: V1Client) =>
  c(client).get(`/artifacts/${encodeURIComponent(artifactId)}/functions`, T.functionsPage, { ...o, query: q })
export const getFunction = (artifactId: string, functionId: string, o: Sig = {}, client?: V1Client) =>
  c(client).get(`/artifacts/${encodeURIComponent(artifactId)}/functions/${encodeURIComponent(functionId)}`, T.functionDetail, o)
/** Local evidence only; the UI never sends `approval_id` (cloud code transfer is disabled server-side). */
export const shareFunctions = (req: { investigation_id: string; artifact_id: string; function_ids: string[]; include_pseudocode?: string[] }, client?: V1Client) =>
  c(client).post("/deep/functions/share", req, T.shareResult)
export interface ReferenceInput {
  path: string
  vendor: string
  product: string
  version: string
  arch: (typeof T.REFERENCE_ARCHES)[number]
  channel: (typeof T.REFERENCE_CHANNELS)[number]
  source_note?: string
}
export const registerReference = (r: ReferenceInput, client?: V1Client) => c(client).post("/references/register", r, T.reference)
export const listReferences = (o: Sig = {}, client?: V1Client) => c(client).get("/references", T.items(T.reference), o)
export const startCompare = (req: { artifact_id: string; reference_id: string; investigation_id?: string }, client?: V1Client) => c(client).post("/analysis/compare", req, T.accepted)
export const listComparisons = (q: PageQ & { artifact_id?: string; reference_id?: string }, o: Sig = {}, client?: V1Client) =>
  c(client).get("/comparisons", T.items(T.comparison), { ...o, query: q })
export const getComparison = (id: string, o: Sig = {}, client?: V1Client) => c(client).get(`/comparisons/${encodeURIComponent(id)}`, T.comparison, o)

// ---------------------------------------------------------------- sandbox (Agent 7, docs/api/sandbox.md)

export const listSandboxBackends = (o: Sig = {}, client?: V1Client) => c(client).get("/sandbox/backends", T.items(T.sandboxBackend), o)
export const getSandboxStatus = (o: Sig = {}, client?: V1Client) => c(client).get("/sandbox/status", T.sandboxStatus, o)
export const createPreflight = (backendId: string, artifactId: string, client?: V1Client) =>
  c(client).post("/sandbox/preflight", { backend_id: backendId, artifact_id: artifactId }, T.preflightEnvelope)
export const createSandboxSession = (req: { preflight_id: string; duration_s: number; network: "off"; timeout_behavior?: "stop_session"; investigation_id?: string }, client?: V1Client) =>
  c(client).post("/sandbox/sessions", req, T.sandboxSession)
export const listSandboxSessions = (q: PageQ & { state?: string }, o: Sig = {}, client?: V1Client) => c(client).get("/sandbox/sessions", T.paged(T.sandboxSession), { ...o, query: q })
export const getSandboxSession = (id: string, o: Sig = {}, client?: V1Client) => c(client).get(`/sandbox/sessions/${encodeURIComponent(id)}`, T.sandboxSession, o)
/** Scoped to this session only: the body is `{}` (no PID or instance is ever sent). */
export const stopSandboxSession = (id: string, client?: V1Client) => c(client).post(`/sandbox/sessions/${encodeURIComponent(id)}/stop`, {}, T.sandboxSession)
export const reconcileSandboxSession = (id: string, client?: V1Client) => c(client).post(`/sandbox/sessions/${encodeURIComponent(id)}/reconcile`, {}, T.sandboxSession)
export const listSandboxEvents = (id: string, q: { after?: number; limit?: number }, o: Sig = {}, client?: V1Client) =>
  c(client).get(`/sandbox/sessions/${encodeURIComponent(id)}/events`, T.sandboxEventsPage, { ...o, query: q })
export const getSandboxReport = (id: string, o: Sig = {}, client?: V1Client) => c(client).get(`/sandbox/sessions/${encodeURIComponent(id)}/report`, T.sandboxReportEnvelope, o)

// ---------------------------------------------------------------- history (Agent 9, docs/api/history.md)

const inv = (id: string) => `/investigations/${encodeURIComponent(id)}`
export const getTimeline = (id: string, q: PageQ & { window_s?: number }, o: Sig = {}, client?: V1Client) => c(client).get(`${inv(id)}/timeline`, T.timeline, { ...o, query: q })
export const getHistory = (id: string, o: Sig = {}, client?: V1Client) => c(client).get(`${inv(id)}/history`, T.history, o)
export const getGraph = (id: string, q: { depth?: number; limit?: number }, o: Sig = {}, client?: V1Client) => c(client).get(`${inv(id)}/graph`, T.graph, { ...o, query: q })
export const listBaselines = (q: PageQ & { status?: string }, o: Sig = {}, client?: V1Client) => c(client).get("/baselines", T.paged(T.baseline), { ...o, query: q })
export const createBaseline = (req: { name: string; scope?: string[]; window_days?: number; notes?: string }, client?: V1Client) => c(client).post("/baselines", req, T.baseline)
export const listBaselineItems = (id: string, q: PageQ, o: Sig = {}, client?: V1Client) => c(client).get(`/baselines/${encodeURIComponent(id)}/items`, T.paged(T.baselineItem), { ...o, query: q })
export const compareBaseline = (id: string, req: { window_days?: number; investigation_id?: string }, client?: V1Client) =>
  c(client).post(`/baselines/${encodeURIComponent(id)}/compare`, req, T.baselineComparison)
export const replayRules = (id: string, client?: V1Client) => c(client).post(`${inv(id)}/replay`, { mode: "rules" }, T.replayAccepted)
export interface AiReplayRequest {
  mode: "ai"
  provider_id: string
  model?: string
  ai_mode?: Mode
  reasoning?: Reasoning
  budget?: Budget
  approval_id?: string
}
export const replayAi = (id: string, req: AiReplayRequest, client?: V1Client) => c(client).post(`${inv(id)}/replay`, req, T.replayAccepted)
export const getReplay = (id: string, o: Sig = {}, client?: V1Client) => c(client).get(`/replays/${encodeURIComponent(id)}`, T.replay, o)
/** Redacted export without raw data. Raw exports go through approvals.ts `exportRaw`. */
export const exportInvestigation = (id: string, format: T.ExportFormat, client?: V1Client) => c(client).post(`${inv(id)}/export`, { format }, T.exportResult)
export const listWatchlists = (q: PageQ & { include_deleted?: boolean }, o: Sig = {}, client?: V1Client) => c(client).get("/watchlists", T.paged(T.watchlist), { ...o, query: q })
export const createWatchlist = (req: { name: string; kind: (typeof T.WATCH_KINDS)[number]; value: string; note?: string }, client?: V1Client) => c(client).post("/watchlists", req, T.watchlist)
export const deleteWatchlist = (id: string, client?: V1Client) => c(client).post(`/watchlists/${encodeURIComponent(id)}/delete`, {}, T.watchlist)
export const listWatchHits = (q: PageQ & { after?: number; watchlist_id?: string }, o: Sig = {}, client?: V1Client) => c(client).get("/watchlists/hits", T.watchHitsPage, { ...o, query: q })
export const getDetectorHealth = (o: Sig = {}, client?: V1Client) => c(client).get("/detectors/health", T.detectorHealth, o)
export const listFpReviews = (q: PageQ & { investigation_id?: string; rule_id?: string; decision?: string }, o: Sig = {}, client?: V1Client) =>
  c(client).get("/fp-reviews", T.paged(T.fpReview), { ...o, query: q })
export const createFpReview = (req: { investigation_id?: string; decision: T.FpDecision; rule_id?: string; note?: string; evidence_refs?: string[]; supersedes?: string }, client?: V1Client) =>
  c(client).post("/fp-reviews", req, T.fpReview)
export const getStorage = (o: Sig = {}, client?: V1Client) => c(client).get("/storage", T.storage, o)

// ---------------------------------------------------------------- triage (docs/api/triage.md)

/** Free-text question -> search investigation plus the `triage.search` job that gathers its hits. */
export const startSearch = (req: { query: string; scopes?: string[] }, client?: V1Client) => c(client).post("/investigations/search", req, T.triageStarted)
/** Folder -> folder investigation plus the `triage.folder` job (nothing in the folder is executed). */
export const startFolder = (req: { path: string; recursive?: boolean; max_files?: number }, client?: V1Client) => c(client).post("/investigations/folder", req, T.triageStarted)
export const runTriage = (investigationId: string, client?: V1Client) =>
  c(client).post(`/investigations/${encodeURIComponent(investigationId)}/triage/run`, {}, T.accepted)
export const listSearchHits = (investigationId: string, q: PageQ & { source?: string; job_id?: string }, o: Sig = {}, client?: V1Client) =>
  c(client).get(`/investigations/${encodeURIComponent(investigationId)}/triage/hits`, T.searchHitsPage, { ...o, query: q })
export const listFolderFiles = (
  investigationId: string,
  q: PageQ & { sort?: T.FileSort; order?: "asc" | "desc"; kind?: string; band?: string; job_id?: string },
  o: Sig = {},
  client?: V1Client,
) => c(client).get(`/investigations/${encodeURIComponent(investigationId)}/triage/files`, T.folderFilesPage, { ...o, query: q })
/** The terms the fixed extraction rules find in a question (no search is run). */
export const previewTerms = (q: string, o: Sig = {}, client?: V1Client) => c(client).get("/triage/terms", T.termsPreview, { ...o, query: { q } })

// ---------------------------------------------------------------- MCP server (docs/api/mcp.md)

export const getMcpStatus = (o: Sig = {}, client?: V1Client) => c(client).get("/mcp/status", T.mcpStatus, o)
export const getMcpTools = (o: Sig = {}, client?: V1Client) => c(client).get("/mcp/tools", T.mcpTools, o)
export const getMcpConnection = (o: Sig = {}, client?: V1Client) => c(client).get("/mcp/connection", T.mcpConnection, o)
export const rotateMcpToken = (client?: V1Client) => c(client).post("/mcp/http-token/rotate", {}, T.mcpConnection)
export const listMcpCalls = (q: PageQ & { tool?: string; status?: string; client?: string }, o: Sig = {}, client?: V1Client) =>
  c(client).get("/mcp/calls", T.paged(T.mcpCall), { ...o, query: q })
export const listMcpEvents = (q: PageQ & { level?: string }, o: Sig = {}, client?: V1Client) => c(client).get("/mcp/events", T.paged(T.mcpEvent), { ...o, query: q })
export const listMcpPending = (q: PageQ & { status?: string }, o: Sig = {}, client?: V1Client) => c(client).get("/mcp/pending", T.paged(T.mcpPending), { ...o, query: q })
export const decideMcpPending = (id: string, decision: "approve" | "deny", approvalId?: string, client?: V1Client) =>
  c(client).post(`/mcp/pending/${encodeURIComponent(id)}/decide`, approvalId ? { decision, approval_id: approvalId } : { decision }, T.mcpPending)
export const testMcp = (req: { tool?: string }, client?: V1Client) => c(client).post("/mcp/test", req, T.accepted)
