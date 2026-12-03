/**
 * Approval boundary (LEDGER §5/§7). The UI requests an approval (`POST /approvals`) only after an explicit user
 * confirmation, and only with the binder input the owning backend prepared:
 * - `ai.cloud_transfer`: the estimate's `approval_request`, verbatim (docs/api/ai.md "Cloud approval flow").
 * - `intel.lookup`: `details.{action,target,params}` of the research endpoint's 403 `approval_required`.
 * - `rules.accept` / `rules.rollback`: `{proposal_id}+{preview_id}` / `{exception_id}+{}` (docs/api/rules.md §2).
 * - `history.*`: the server's `approval_request` (403 details, or `GET /storage` `cleanup`), verbatim.
 * - `sandbox.cleanup` / `sandbox.start` / `sandbox.setup`: `{session_id}` / `{backend_id, step}` + the documented params (docs/api/sandbox.md "Approvals").
 * Privileged endpoints are then called with the same parameters plus `approval_id`. The server re-checks
 * everything; these guards make sure the UI never tries otherwise (e.g. on model output or on opening a drawer).
 */
import type { AiReplayRequest, ChatRequest, ExplainRequest } from "./api"
import { v1, type V1Client } from "./client"
import { V1Error } from "./errors"
import {
  acceptResult,
  accepted,
  approvalEnvelope,
  approvalRequest,
  baseline,
  cleanupResult,
  exportResult,
  rollbackResult,
  sandboxSession,
  sandboxSetupResult,
  type Approval,
  type ApprovalRequest,
  type Estimate,
  type ExportFormat,
  type IntelApprovalNeeded,
  type SandboxSession,
} from "./types"
import { parse } from "./validate"

export class ApprovalBoundaryError extends V1Error {
  constructor(message: string) {
    super("approval_boundary", message)
    this.name = "ApprovalBoundaryError"
  }
}

/** Proof that a person clicked the confirm control. Created only by `userConfirmed()` in a click handler. */
export interface UserConfirmation {
  readonly confirmed: true
  readonly at: number
}

export const userConfirmed = (): UserConfirmation => ({ confirmed: true, at: Date.now() })

export interface ApprovalDraft {
  action: string
  target: Record<string, unknown>
  params: Record<string, unknown>
}

/** `POST /approvals {action, target, params, confirm: true}`; refuses without a user confirmation. */
export async function issueApproval(draft: ApprovalDraft, confirmation: UserConfirmation | null | undefined, client?: V1Client): Promise<Approval> {
  if (confirmation?.confirmed !== true) throw new ApprovalBoundaryError("An approval can only be requested after you confirm it.")
  const r = await (client ?? v1()).post("/approvals", { action: draft.action, target: draft.target, params: draft.params, confirm: true }, approvalEnvelope)
  if (r.approval.action !== draft.action) throw new V1Error("invalid_response", "$.approval.action: approval issued for a different action")
  return r.approval
}

/** Why an approval cannot be used for `action` right now, or null when it can. */
export function approvalProblem(a: Approval | null | undefined, action: string, now = Date.now()): string | null {
  if (!a) return "No approval"
  if (a.action !== action) return `Approval was issued for ${a.action}, not ${action}`
  if (a.status !== "active") return `Approval is ${a.status}`
  const exp = Date.parse(a.expires_at)
  if (!Number.isFinite(exp) || exp <= now) return "Approval expired"
  return null
}

function requireUsable(a: Approval | null | undefined, action: string, now?: number): Approval {
  const p = approvalProblem(a, action, now)
  if (p) throw new ApprovalBoundaryError(p)
  return a!
}

// ---------------------------------------------------------------- AI (ai.cloud_transfer)

/**
 * A run needs an approval when the server says so, or (defensively) when anything non-local would be sent
 * without a cache hit. A cloud estimate without an `approval_request` cannot be run at all.
 */
export const needsApproval = (e: Pick<Estimate, "requires_approval" | "locality" | "cache">) =>
  e.requires_approval || (e.locality !== "local" && !e.cache.hit)

/** The server-prepared approval request, exactly as received (only `confirm: true` is normalized). */
export function cloudApprovalDraft(e: Pick<Estimate, "approval_request" | "requires_approval" | "locality" | "cache">): ApprovalDraft {
  const r: ApprovalRequest | null = e.approval_request
  if (!r) throw new ApprovalBoundaryError("The server did not prepare an approval request for this cloud transfer, so it cannot be sent.")
  return { action: r.action, target: r.target, params: r.params }
}

const paramStr = (p: Record<string, unknown>, k: string) => (typeof p[k] === "string" ? (p[k] as string) : undefined)

/**
 * Explain body. Approval-gated runs take provider/model/mode/budget from the approved request (so the request
 * matches what was bound) plus `approval_id`; local runs never carry an approval.
 */
export function explainBody(req: ExplainRequest, e: Estimate, approval: Approval | null, now?: number): ExplainRequest {
  // Local runs never carry an approval (undefined keys are dropped by JSON serialization).
  if (!needsApproval(e)) return { ...req, approval_id: undefined }
  const draft = cloudApprovalDraft(e)
  const a = requireUsable(approval, draft.action, now)
  const p = draft.params
  return {
    investigation_id: req.investigation_id,
    provider_id: paramStr(p, "provider_id") ?? req.provider_id,
    model: paramStr(p, "model") ?? req.model,
    mode: (paramStr(p, "mode") as ExplainRequest["mode"]) ?? req.mode,
    reasoning: (paramStr(p, "reasoning") as ExplainRequest["reasoning"]) ?? req.reasoning,
    budget: (p.budget as ExplainRequest["budget"]) ?? req.budget,
    approval_id: a.id,
  }
}

/** AI replay body (history.md "Replay"): the explain parameters (approved ones for cloud runs) as `{mode:"ai", …, ai_mode}`. */
export function aiReplayBody(req: ExplainRequest, e: Estimate, approval: Approval | null, now?: number): AiReplayRequest {
  const b = explainBody(req, e, approval, now)
  return { mode: "ai", provider_id: b.provider_id, model: b.model, ai_mode: b.mode, reasoning: b.reasoning, budget: b.budget, approval_id: b.approval_id }
}

export function chatBody(req: ChatRequest, e: Estimate, approval: Approval | null, now?: number): ChatRequest {
  if (!needsApproval(e)) return { ...req, approval_id: undefined }
  const draft = cloudApprovalDraft(e)
  const a = requireUsable(approval, draft.action, now)
  const p = draft.params
  return {
    message: paramStr(p, "message") ?? req.message,
    provider_id: paramStr(p, "provider_id") ?? req.provider_id,
    model: paramStr(p, "model") ?? req.model,
    mode: (paramStr(p, "mode") as ChatRequest["mode"]) ?? req.mode,
    reasoning: (paramStr(p, "reasoning") as ChatRequest["reasoning"]) ?? req.reasoning,
    budget: (p.budget as ChatRequest["budget"]) ?? req.budget,
    approval_id: a.id,
  }
}

// ---------------------------------------------------------------- intel (intel.lookup)

/** The binder input from the research endpoint's `approval_required` details, verbatim. */
export const intelApprovalDraft = (d: IntelApprovalNeeded): ApprovalDraft => ({ action: d.action, target: d.target, params: d.params })

// ---------------------------------------------------------------- rules

export const draftAcceptApproval = (proposalId: string, previewId: string): ApprovalDraft => ({
  action: "rules.accept",
  target: { proposal_id: proposalId },
  params: { preview_id: previewId },
})

export const draftRollbackApproval = (exceptionId: string): ApprovalDraft => ({ action: "rules.rollback", target: { exception_id: exceptionId }, params: {} })

export async function acceptProposal(
  proposalId: string,
  args: { previewId: string | null | undefined; approval: Approval | null; confirmation: UserConfirmation | null | undefined },
  client?: V1Client,
) {
  if (args.confirmation?.confirmed !== true) throw new ApprovalBoundaryError("Accepting a rule change needs your explicit confirmation.")
  if (!args.previewId) throw new ApprovalBoundaryError("Preview the proposal before accepting it.")
  const a = requireUsable(args.approval, "rules.accept")
  return (client ?? v1()).post(`/rule-proposals/${encodeURIComponent(proposalId)}/accept`, { approval_id: a.id, preview_id: args.previewId }, acceptResult)
}

export async function rollbackException(exceptionId: string, args: { approval: Approval | null; confirmation: UserConfirmation | null | undefined }, client?: V1Client) {
  if (args.confirmation?.confirmed !== true) throw new ApprovalBoundaryError("Rolling back needs your explicit confirmation.")
  const a = requireUsable(args.approval, "rules.rollback")
  return (client ?? v1()).post(`/rules/${encodeURIComponent(exceptionId)}/rollback`, { approval_id: a.id }, rollbackResult)
}

// ---------------------------------------------------------------- history (server-prepared approval_request)

/** The server's `approval_request`, exactly as received (only `confirm: true` is normalized). */
export const serverApprovalDraft = (r: ApprovalRequest): ApprovalDraft => ({ action: r.action, target: r.target, params: r.params })

/** `details.approval_request` of a 403 `approval_required`, validated; null for any other error. */
export function approvalRequestOf(e: unknown): ApprovalRequest | null {
  if (!(e instanceof V1Error) || e.code !== "approval_required" || !e.details) return null
  try {
    return parse(approvalRequest, e.details.approval_request, "$.error.details.approval_request")
  } catch {
    return null
  }
}

/**
 * Asks the server which approval an action needs: the privileged endpoint is called without `approval_id`, which the
 * server refuses with 403 `approval_required` (changing nothing) and the exact `approval_request` to issue.
 */
async function askApprovalRequest(call: () => Promise<unknown>): Promise<ApprovalRequest> {
  try {
    await call()
  } catch (e) {
    const r = approvalRequestOf(e)
    if (r) return r
    throw e
  }
  throw new V1Error("invalid_response", "The server did not ask for an approval for this action.")
}

const bl = (id: string) => `/baselines/${encodeURIComponent(id)}/approve`
const ex = (id: string) => `/investigations/${encodeURIComponent(id)}/export`

export const requestBaselineApproval = (baselineId: string, client?: V1Client) => askApprovalRequest(() => (client ?? v1()).post(bl(baselineId), {}, baseline))

export async function approveBaseline(baselineId: string, args: { approval: Approval | null; confirmation: UserConfirmation | null | undefined }, client?: V1Client) {
  if (args.confirmation?.confirmed !== true) throw new ApprovalBoundaryError("Approving a baseline needs your explicit confirmation.")
  const a = requireUsable(args.approval, "history.baseline_approve")
  return (client ?? v1()).post(bl(baselineId), { approval_id: a.id }, baseline)
}

export const requestRawExportApproval = (investigationId: string, format: ExportFormat, client?: V1Client) =>
  askApprovalRequest(() => (client ?? v1()).post(ex(investigationId), { format, include_raw: true }, exportResult))

/** Export with unredacted evidence data. Only reachable through the explicit raw checkbox, a confirmation and an approval. */
export async function exportRaw(investigationId: string, format: ExportFormat, args: { approval: Approval | null; confirmation: UserConfirmation | null | undefined }, client?: V1Client) {
  if (args.confirmation?.confirmed !== true) throw new ApprovalBoundaryError("A raw export needs your explicit confirmation.")
  const a = requireUsable(args.approval, "history.export_raw")
  return (client ?? v1()).post(ex(investigationId), { format, include_raw: true, approval_id: a.id }, exportResult)
}

/** `before` omitted: the server's default cutoff (today − retention days). */
export const requestCleanupApproval = (before: string | undefined, client?: V1Client) =>
  askApprovalRequest(() => (client ?? v1()).post("/storage/cleanup", before ? { before } : {}, cleanupResult))

/** Repeats the approved request's `before` (the cutoff is bound into the approval) plus `approval_id`. */
export async function storageCleanup(args: { request: ApprovalRequest; approval: Approval | null; confirmation: UserConfirmation | null | undefined }, client?: V1Client) {
  if (args.confirmation?.confirmed !== true) throw new ApprovalBoundaryError("Deleting history needs your explicit confirmation.")
  const a = requireUsable(args.approval, "history.storage_cleanup")
  const before = args.request.params.before
  return (client ?? v1()).post("/storage/cleanup", typeof before === "string" ? { approval_id: a.id, before } : { approval_id: a.id }, cleanupResult)
}

// ---------------------------------------------------------------- home network (lan.vendor_lookup)

export const requestLanVendorApproval = (client?: V1Client) => askApprovalRequest(() => (client ?? v1()).post("/lan/vendors/lookup", {}, accepted))

/** Repeats the approved OUI list (bound into the approval) plus `approval_id`; only 3-byte prefixes leave the PC. */
export async function lanVendorLookup(args: { request: ApprovalRequest; approval: Approval | null; confirmation: UserConfirmation | null | undefined }, client?: V1Client) {
  if (args.confirmation?.confirmed !== true) throw new ApprovalBoundaryError("Contacting api.macvendors.com needs your explicit confirmation.")
  const a = requireUsable(args.approval, "lan.vendor_lookup")
  return (client ?? v1()).post("/lan/vendors/lookup", { approval_id: a.id, ouis: args.request.params.ouis }, accepted)
}

// ---------------------------------------------------------------- sandbox

export const draftSandboxCleanup = (sessionId: string, preserveEvents: boolean): ApprovalDraft => ({
  action: "sandbox.cleanup",
  target: { session_id: sessionId },
  params: { preserve_events: preserveEvents },
})

export async function cleanupSandboxSession(
  sessionId: string,
  args: { preserveEvents: boolean; approval: Approval | null; confirmation: UserConfirmation | null | undefined },
  client?: V1Client,
) {
  if (args.confirmation?.confirmed !== true) throw new ApprovalBoundaryError("Cleanup needs your explicit confirmation.")
  const a = requireUsable(args.approval, "sandbox.cleanup")
  return (client ?? v1()).post(`/sandbox/sessions/${encodeURIComponent(sessionId)}/cleanup`, { approval_id: a.id, preserve_events: args.preserveEvents }, sandboxSession)
}

/** `sandbox.start` params must equal the session's (sandbox.md "Approvals"). */
export const draftSandboxStart = (s: Pick<SandboxSession, "id" | "duration_s" | "timeout_behavior">): ApprovalDraft => ({
  action: "sandbox.start",
  target: { session_id: s.id },
  params: { duration_s: s.duration_s, timeout_behavior: s.timeout_behavior },
})

/** Only callable when `sandboxStartGate` allows it; the server refuses with 503 while execution is disabled. */
export async function startSandboxSession(sessionId: string, args: { approval: Approval | null; confirmation: UserConfirmation | null | undefined }, client?: V1Client) {
  if (args.confirmation?.confirmed !== true) throw new ApprovalBoundaryError("Starting a sandbox session needs your explicit confirmation.")
  const a = requireUsable(args.approval, "sandbox.start")
  return (client ?? v1()).post(`/sandbox/sessions/${encodeURIComponent(sessionId)}/start`, { approval_id: a.id }, sandboxSession)
}

/** `sandbox.setup` (docs/api/sandbox.md "Setup"): one named step of one backend; the preview lists exactly what will change. */
export const draftSandboxSetup = (step: "start_services" | "prepare_box", backendId = "sandboxie_plus"): ApprovalDraft => ({
  action: "sandbox.setup",
  target: { backend_id: backendId, step },
  params: {},
})

/** Runs an approved setup step. The server answers 200 even when the step failed (`setup.ok` false with a plain message). */
export async function runSandboxSetup(
  step: "start_services" | "prepare_box",
  args: { approval: Approval | null; confirmation: UserConfirmation | null | undefined; backendId?: string },
  client?: V1Client,
) {
  if (args.confirmation?.confirmed !== true) throw new ApprovalBoundaryError("A setup step needs your explicit confirmation.")
  const a = requireUsable(args.approval, "sandbox.setup")
  const path = step === "start_services" ? "/sandbox/setup/start-services" : "/sandbox/setup/prepare-box"
  return (client ?? v1()).post(path, { approval_id: a.id, backend_id: args.backendId ?? "sandboxie_plus" }, sandboxSetupResult)
}
