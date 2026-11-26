import { describe, expect, test } from "bun:test"
import {
  acceptProposal,
  approvalProblem,
  ApprovalBoundaryError,
  chatBody,
  cloudApprovalDraft,
  aiReplayBody,
  draftAcceptApproval,
  draftRollbackApproval,
  explainBody,
  intelApprovalDraft,
  issueApproval,
  needsApproval,
  rollbackException,
  userConfirmed,
} from "./approvals"
import { fakeClient, jsonResponse } from "./testkit"
import type { Approval } from "./types"
import { contract } from "@/features/__fixtures__/captured/contract"
import { fxEstimateChatCloud, fxEstimateCloud, fxEstimateLocal } from "@/features/analysis/__fixtures__/analysis"
import { fxIntelApprovalNeeded } from "@/features/research/__fixtures__/research"
import { fxAcceptResult, fxRollbackResult } from "@/features/rules/__fixtures__/rules"

const future = new Date(Date.now() + 120_000).toISOString()
const approval = (over: Partial<Approval> = {}): Approval => ({
  id: "apv_1",
  action: "ai.cloud_transfer",
  status: "active",
  binding_digest: "b".repeat(64),
  binding: {},
  preview: {},
  scope: null,
  created_at: "2026-01-01T00:00:00.000Z",
  expires_at: future,
  consumed_at: null,
  ...over,
})

describe("issuing approvals", () => {
  test("never calls the server without an explicit user confirmation", async () => {
    const { client, calls } = fakeClient(() => jsonResponse(201, { approval: approval() }))
    const draft = cloudApprovalDraft(fxEstimateCloud)
    await expect(issueApproval(draft, null, client)).rejects.toBeInstanceOf(ApprovalBoundaryError)
    await expect(issueApproval(draft, { confirmed: false } as never, client)).rejects.toBeInstanceOf(ApprovalBoundaryError)
    expect(calls).toHaveLength(0)
  })

  test("ai.cloud_transfer: POSTs the estimate's approval_request verbatim (no extra params)", async () => {
    const { client, calls } = fakeClient(() => jsonResponse(201, { approval: approval() }))
    await issueApproval(cloudApprovalDraft(fxEstimateCloud), userConfirmed(), client)
    expect(calls[0].url).toBe("/api/v1/approvals")
    expect(calls[0].body).toEqual(fxEstimateCloud.approval_request)
    expect(Object.keys((calls[0].body as { params: object }).params).sort()).toEqual(["budget", "mode", "model", "operation", "provider_id"])
  })

  test("chat uses its own approval_request", async () => {
    const { client, calls } = fakeClient(() => jsonResponse(201, { approval: approval() }))
    await issueApproval(cloudApprovalDraft(fxEstimateChatCloud), userConfirmed(), client)
    expect(calls[0].body).toEqual(fxEstimateChatCloud.approval_request)
  })

  test("a cloud estimate without approval_request cannot be sent", () => {
    expect(() => cloudApprovalDraft({ ...fxEstimateCloud, approval_request: null })).toThrow(ApprovalBoundaryError)
  })

  test("rejects an approval issued for a different action", async () => {
    const { client } = fakeClient(() => jsonResponse(201, { approval: approval({ action: "intel.lookup" }) }))
    const err = await issueApproval(cloudApprovalDraft(fxEstimateCloud), userConfirmed(), client).catch((e) => e)
    expect(err.code).toBe("invalid_response")
  })

  test("intel.lookup: target/params come verbatim from the approval_required details", () => {
    expect(intelApprovalDraft(fxIntelApprovalNeeded)).toEqual({ action: "intel.lookup", target: fxIntelApprovalNeeded.target, params: fxIntelApprovalNeeded.params })
  })

  test("rules binder inputs match docs/api/rules.md §2", () => {
    expect(draftAcceptApproval("rprop_1", "rpv_1")).toEqual({ action: "rules.accept", target: { proposal_id: "rprop_1" }, params: { preview_id: "rpv_1" } })
    expect(draftRollbackApproval("rexc_1")).toEqual({ action: "rules.rollback", target: { exception_id: "rexc_1" }, params: {} })
  })
})

describe("using approvals", () => {
  test("approvalProblem checks action, status and expiry", () => {
    expect(approvalProblem(approval(), "ai.cloud_transfer")).toBeNull()
    expect(approvalProblem(null, "ai.cloud_transfer")).toBe("No approval")
    expect(approvalProblem(approval(), "rules.accept")).toContain("not rules.accept")
    expect(approvalProblem(approval({ status: "consumed" }), "ai.cloud_transfer")).toBe("Approval is consumed")
    expect(approvalProblem(approval({ expires_at: "2020-01-01T00:00:00.000Z" }), "ai.cloud_transfer")).toBe("Approval expired")
  })

  test("needsApproval: server flag, plus any non-local run without a cache hit", () => {
    expect(needsApproval(fxEstimateLocal)).toBe(false)
    expect(needsApproval(fxEstimateCloud)).toBe(true)
    expect(needsApproval({ ...fxEstimateCloud, requires_approval: false })).toBe(true)
    expect(needsApproval({ ...fxEstimateCloud, requires_approval: false, cache: { hit: true, analysis_id: "an_x" } })).toBe(false)
  })

  test("local explain never carries an approval", () => {
    const req = { investigation_id: "inv_1", provider_id: "aip_1", model: "m", mode: "quick" as const }
    expect(explainBody(req, fxEstimateLocal, approval())).toEqual(req)
  })

  test("cloud explain takes provider/model/mode/budget from the approved request and adds approval_id", () => {
    const p = fxEstimateCloud.approval_request!.params
    const body = explainBody({ investigation_id: "inv_x", provider_id: "aip_other", model: "other", mode: "deep", budget: { max_cost: 9 } }, fxEstimateCloud, approval())
    expect(body).toEqual({ investigation_id: "inv_x", provider_id: p.provider_id as string, model: p.model as string, mode: "quick", budget: p.budget as object, approval_id: "apv_1" })
    expect(() => explainBody({ investigation_id: "inv_x", provider_id: "aip" }, fxEstimateCloud, null)).toThrow(ApprovalBoundaryError)
    expect(() => explainBody({ investigation_id: "inv_x", provider_id: "aip" }, fxEstimateCloud, approval({ action: "intel.lookup" }))).toThrow(ApprovalBoundaryError)
  })

  test("the captured approval_request params reproduce the explain body the server accepted", () => {
    const sent = (contract.ai_approval_cloud.body as { approval: { id: string } }).approval
    const body = explainBody({ investigation_id: String(fxEstimateCloud.approval_request!.target.investigation_id), provider_id: "x" }, fxEstimateCloud, approval({ id: sent.id }))
    expect(body.approval_id).toBe(sent.id)
    expect(contract.ai_explain_cloud_accepted.status).toBe(202)
  })

  test("cloud chat body takes the message from the approved request", () => {
    const chat = chatBody({ message: "other", provider_id: "x" }, fxEstimateChatCloud, approval())
    expect(chat.message).toBe(fxEstimateChatCloud.approval_request!.params.message as string)
    expect(chat.approval_id).toBe("apv_1")
  })

  test("the reasoning level comes from the approved request, not from the form", () => {
    const approved = { ...fxEstimateCloud, approval_request: { ...fxEstimateCloud.approval_request!, params: { ...fxEstimateCloud.approval_request!.params, reasoning: "high" } } }
    const form = { investigation_id: "inv_x", provider_id: "aip", reasoning: "off" as const }
    expect(explainBody(form, approved, approval()).reasoning).toBe("high")
    expect(aiReplayBody(form, approved, approval()).reasoning).toBe("high")
    expect(explainBody(form, fxEstimateLocal, null).reasoning).toBe("off")
  })

  test("rule accept needs confirmation, a preview and a rules.accept approval; validates the answer", async () => {
    const { client, calls } = fakeClient(() => jsonResponse(200, fxAcceptResult))
    const ok = approval({ action: "rules.accept" })
    await expect(acceptProposal("rprop_1", { previewId: "rpv_1", approval: ok, confirmation: null }, client)).rejects.toBeInstanceOf(ApprovalBoundaryError)
    await expect(acceptProposal("rprop_1", { previewId: null, approval: ok, confirmation: userConfirmed() }, client)).rejects.toThrow("Preview")
    await expect(acceptProposal("rprop_1", { previewId: "rpv_1", approval: approval(), confirmation: userConfirmed() }, client)).rejects.toThrow("not rules.accept")
    expect(calls).toHaveLength(0)
    const r = await acceptProposal("rprop_1", { previewId: "rpv_1", approval: ok, confirmation: userConfirmed() }, client)
    expect(r.exception.status).toBe("active")
    expect(calls[0].url).toBe("/api/v1/rule-proposals/rprop_1/accept")
    expect(calls[0].body).toEqual({ approval_id: "apv_1", preview_id: "rpv_1" })
  })

  test("rollback needs confirmation and a rules.rollback approval", async () => {
    const { client, calls } = fakeClient(() => jsonResponse(200, fxRollbackResult))
    await expect(rollbackException("rexc_1", { approval: approval({ action: "rules.rollback" }), confirmation: undefined }, client)).rejects.toBeInstanceOf(ApprovalBoundaryError)
    expect(calls).toHaveLength(0)
    const r = await rollbackException("rexc_1", { approval: approval({ action: "rules.rollback" }), confirmation: userConfirmed() }, client)
    expect(r.exception.status).toBe("rolled_back")
    expect(calls[0].url).toBe("/api/v1/rules/rexc_1/rollback")
  })
})
