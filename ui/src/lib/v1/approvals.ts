/**
 * Approval boundary (LEDGER §5/§7). The UI may only request an approval (`POST /approvals` with
 * `confirm: true`) after an explicit user confirmation, and may only call a privileged endpoint with an
 * approval that is active, unexpired and issued for that action. The server re-checks everything; these
 * guards make sure the UI never even tries the wrong thing (e.g. on model output or on opening a drawer).
 */
import { anyObject, type ExplainRequest } from "./api"
import { v1, type V1Client } from "./client"
import { V1Error } from "./errors"
import { approvalEnvelope, type Approval, type Estimate, type Indicator } from "./types"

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

// ---------------------------------------------------------------- binder inputs (server recomputes the binding)

export const CLOUD_ACTION = "ai.cloud_transfer"

/** Cloud never runs without approval, whatever the estimate says. */
export const needsApproval = (e: Estimate) => e.requires_approval || e.locality === "cloud"
export const approvalActionFor = (e: Estimate) => e.approval_action ?? CLOUD_ACTION

export function draftExplainApproval(req: Omit<ExplainRequest, "approval_id">, e: Estimate): ApprovalDraft {
  return {
    action: approvalActionFor(e),
    target: { investigation_id: req.investigation_id },
    params: { provider_id: req.provider_id, model: req.model, budget: req.budget, payload_digest: e.transfer_preview?.payload_digest ?? null },
  }
}

export function draftIntelApproval(investigationId: string | undefined, indicators: Indicator[], providers: string[]): ApprovalDraft {
  return {
    action: "intel.lookup",
    target: investigationId ? { investigation_id: investigationId } : {},
    params: { indicators: indicators.map((i) => ({ type: i.type, value: i.value })), providers: [...providers].sort() },
  }
}

export const draftAcceptApproval = (proposalId: string, previewId: string): ApprovalDraft => ({
  action: "rules.accept",
  target: { proposal_id: proposalId },
  params: { preview_id: previewId },
})

export const draftRollbackApproval = (exceptionId: string): ApprovalDraft => ({ action: "rules.rollback", target: { exception_id: exceptionId }, params: {} })

// ---------------------------------------------------------------- guarded submissions

/**
 * Explain request body. Cloud (or anything the estimate marks as needing approval) requires a usable
 * approval for the estimate's action; local requests never carry one.
 */
export function explainBody(req: Omit<ExplainRequest, "approval_id">, e: Estimate, approval: Approval | null, now?: number): ExplainRequest {
  if (!needsApproval(e)) return { ...req }
  const a = requireUsable(approval, approvalActionFor(e), now)
  return { ...req, approval_id: a.id }
}

export async function acceptProposal(
  proposalId: string,
  args: { previewId: string | null | undefined; approval: Approval | null; confirmation: UserConfirmation | null | undefined },
  client?: V1Client,
) {
  if (args.confirmation?.confirmed !== true) throw new ApprovalBoundaryError("Accepting a rule change needs your explicit confirmation.")
  if (!args.previewId) throw new ApprovalBoundaryError("Preview the proposal before accepting it.")
  const a = requireUsable(args.approval, "rules.accept")
  return (client ?? v1()).post(`/rule-proposals/${encodeURIComponent(proposalId)}/accept`, { approval_id: a.id, preview_id: args.previewId }, anyObject)
}

export async function rollbackException(exceptionId: string, args: { approval: Approval | null; confirmation: UserConfirmation | null | undefined }, client?: V1Client) {
  if (args.confirmation?.confirmed !== true) throw new ApprovalBoundaryError("Rolling back needs your explicit confirmation.")
  const a = requireUsable(args.approval, "rules.rollback")
  return (client ?? v1()).post(`/rules/${encodeURIComponent(exceptionId)}/rollback`, { approval_id: a.id }, anyObject)
}
