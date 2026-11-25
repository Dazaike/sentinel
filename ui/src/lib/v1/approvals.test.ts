import { describe, expect, test } from "bun:test"
import {
  acceptProposal,
  approvalProblem,
  ApprovalBoundaryError,
  draftAcceptApproval,
  draftExplainApproval,
  draftIntelApproval,
  explainBody,
  issueApproval,
  needsApproval,
  rollbackException,
  userConfirmed,
} from "./approvals"
import { fakeClient, jsonResponse } from "./testkit"
import type { Approval } from "./types"
import { fxEstimateCloud, fxEstimateLocal } from "@/features/analysis/__fixtures__/analysis"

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
const req = { investigation_id: "inv_1", provider_id: "prov_cloud", model: "m", budget: { max_tokens: 5000 } }

describe("issuing approvals", () => {
  test("never calls the server without an explicit user confirmation", async () => {
    const { client, calls } = fakeClient(() => jsonResponse(201, { approval: approval() }))
    const draft = draftExplainApproval(req, fxEstimateCloud)
    await expect(issueApproval(draft, null, client)).rejects.toBeInstanceOf(ApprovalBoundaryError)
    await expect(issueApproval(draft, { confirmed: false } as never, client)).rejects.toBeInstanceOf(ApprovalBoundaryError)
    expect(calls).toHaveLength(0)
  })

  test("sends confirm:true with the draft after confirmation", async () => {
    const { client, calls } = fakeClient(() => jsonResponse(201, { approval: approval() }))
    const a = await issueApproval(draftExplainApproval(req, fxEstimateCloud), userConfirmed(), client)
    expect(a.id).toBe("apv_1")
    expect(calls[0].url).toBe("/api/v1/approvals")
    expect(calls[0].body).toMatchObject({ action: "ai.cloud_transfer", target: { investigation_id: "inv_1" }, confirm: true })
    expect(calls[0].body).toMatchObject({ params: { payload_digest: fxEstimateCloud.transfer_preview!.payload_digest } })
  })

  test("rejects an approval issued for a different action", async () => {
    const { client } = fakeClient(() => jsonResponse(201, { approval: approval({ action: "intel.lookup" }) }))
    const err = await issueApproval(draftExplainApproval(req, fxEstimateCloud), userConfirmed(), client).catch((e) => e)
    expect(err.code).toBe("invalid_response")
  })

  test("intel drafts carry exactly the chosen indicators and sorted providers", () => {
    const d = draftIntelApproval("inv_1", [{ type: "sha256", value: "a".repeat(64) }], ["z", "a"])
    expect(d).toEqual({ action: "intel.lookup", target: { investigation_id: "inv_1" }, params: { indicators: [{ type: "sha256", value: "a".repeat(64) }], providers: ["a", "z"] } })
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

  test("local explain never carries an approval; cloud always needs one", () => {
    expect(needsApproval(fxEstimateLocal)).toBe(false)
    expect(explainBody(req, fxEstimateLocal, approval())).toEqual(req)
    expect(needsApproval(fxEstimateCloud)).toBe(true)
    expect(() => explainBody(req, fxEstimateCloud, null)).toThrow(ApprovalBoundaryError)
    expect(explainBody(req, fxEstimateCloud, approval()).approval_id).toBe("apv_1")
  })

  test("a cloud estimate that claims no approval is still gated", () => {
    expect(needsApproval({ ...fxEstimateCloud, requires_approval: false })).toBe(true)
  })

  test("rule accept needs confirmation, a preview and a rules.accept approval", async () => {
    const { client, calls } = fakeClient(() => jsonResponse(200, { id: "prop_1", status: "accepted" }))
    const ok = approval({ action: "rules.accept" })
    await expect(acceptProposal("prop_1", { previewId: "prev_1", approval: ok, confirmation: null }, client)).rejects.toBeInstanceOf(ApprovalBoundaryError)
    await expect(acceptProposal("prop_1", { previewId: null, approval: ok, confirmation: userConfirmed() }, client)).rejects.toThrow("Preview")
    await expect(acceptProposal("prop_1", { previewId: "prev_1", approval: approval(), confirmation: userConfirmed() }, client)).rejects.toThrow("not rules.accept")
    expect(calls).toHaveLength(0)
    await acceptProposal("prop_1", { previewId: "prev_1", approval: ok, confirmation: userConfirmed() }, client)
    expect(calls[0].url).toBe("/api/v1/rule-proposals/prop_1/accept")
    expect(calls[0].body).toEqual({ approval_id: "apv_1", preview_id: "prev_1" })
    expect(draftAcceptApproval("prop_1", "prev_1")).toEqual({ action: "rules.accept", target: { proposal_id: "prop_1" }, params: { preview_id: "prev_1" } })
  })

  test("rollback needs confirmation and a rules.rollback approval", async () => {
    const { client, calls } = fakeClient(() => jsonResponse(200, {}))
    await expect(rollbackException("rex_1", { approval: approval({ action: "rules.rollback" }), confirmation: undefined }, client)).rejects.toBeInstanceOf(ApprovalBoundaryError)
    expect(calls).toHaveLength(0)
    await rollbackException("rex_1", { approval: approval({ action: "rules.rollback" }), confirmation: userConfirmed() }, client)
    expect(calls[0].url).toBe("/api/v1/rules/rex_1/rollback")
  })
})
