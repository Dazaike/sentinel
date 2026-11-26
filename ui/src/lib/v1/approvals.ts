/**
 * Approval boundary (LEDGER §5/§7). The UI requests an approval (`POST /approvals`) only after an explicit user
 * confirmation, and only with the binder input the owning backend prepared:
 * - `ai.cloud_transfer`: the estimate's `approval_request`, verbatim (docs/api/ai.md "Cloud approval flow").
 * - `intel.lookup`: `details.{action,target,params}` of the research endpoint's 403 `approval_required`.
 * - `rules.accept` / `rules.rollback`: `{proposal_id}+{preview_id}` / `{exception_id}+{}` (docs/api/rules.md §2).
 * Privileged endpoints are then called with the same parameters plus `approval_id`. The server re-checks
 * everything; these guards make sure the UI never tries otherwise (e.g. on model output or on opening a drawer).
 */
import type { ChatRequest, CompareRequest, ExplainRequest } from "./api"
import { v1, type V1Client } from "./client"
import { V1Error } from "./errors"
import { acceptResult, approvalEnvelope, rollbackResult, type Approval, type ApprovalRequest, type Estimate, type IntelApprovalNeeded } from "./types"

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
    budget: (p.budget as ExplainRequest["budget"]) ?? req.budget,
    approval_id: a.id,
  }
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
    budget: (p.budget as ChatRequest["budget"]) ?? req.budget,
    approval_id: a.id,
  }
}

export function compareBody(req: CompareRequest, e: Estimate, approval: Approval | null, now?: number): CompareRequest {
  if (!needsApproval(e)) return { ...req, approval_id: undefined }
  const draft = cloudApprovalDraft(e)
  const a = requireUsable(approval, draft.action, now)
  const p = draft.params
  return {
    investigation_id: req.investigation_id,
    targets: Array.isArray(p.targets) ? (p.targets as CompareRequest["targets"]) : req.targets,
    mode: (paramStr(p, "mode") as CompareRequest["mode"]) ?? req.mode,
    budget: (p.budget as CompareRequest["budget"]) ?? req.budget,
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
