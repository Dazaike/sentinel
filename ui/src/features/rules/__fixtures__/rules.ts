// SYNTHETIC TEST FIXTURE — not real data. Used only by tests and the opt-in dev fixture mode.
import type { ProposalRecord, RuleException, RulePreview } from "@/lib/v1/types"
import { fxAnalysis } from "@/features/analysis/__fixtures__/analysis"

export const fxProposal: ProposalRecord = {
  id: "prop_0190a0b0c0d0e0f00112233445566",
  revision: 1,
  status: "pending",
  proposal: fxAnalysis.result!.proposal!,
  validation: { ok: true, errors: [] },
  created_at: "2026-01-01T00:13:00.000Z",
  expires_at: "2099-01-01T00:00:00.000Z",
  source: { kind: "model", analysis_id: fxAnalysis.id },
}

export const fxExpiredProposal: ProposalRecord = {
  ...fxProposal,
  id: "prop_0190a0b0c0d0e0f00112233445567",
  expires_at: "2020-01-01T00:00:00.000Z",
}

export const fxInvalidProposal: ProposalRecord = {
  ...fxProposal,
  id: "prop_0190a0b0c0d0e0f00112233445568",
  status: "unsupported",
  validation: { ok: false, errors: [{ code: "broad_match", message: "A path-only match is too broad." }] },
}

export const fxPreview: RulePreview = {
  id: "prev_0190a0b0c0d0e0f00112233445566",
  proposal_revision: 1,
  rule_revision: 7,
  affected: { current: 1, historical: 4, examples: [{ module: "live", key: "fixture-sample.exe", before: "low", after: "suppressed" }] },
  semantics: {
    before: "Unsigned binary → low severity for every unsigned executable.",
    after: "Unsigned binary → suppressed (kept visible) when sha256 = aaaa…aaaa and path matches; everything else unchanged.",
  },
  limitations: ["Historical counts cover stored scan results only."],
  expires_at: "2099-01-01T00:00:00.000Z",
}

export const fxExceptions: RuleException[] = [
  {
    id: "rex_0190a0b0c0d0e0f00112233445566",
    proposal_id: "prop_0190a0b0c0d0e0f00112233445500",
    rule_id: "live_process.unsigned_binary",
    status: "active",
    created_at: "2025-12-01T00:00:00.000Z",
    expires_at: "2025-12-31T00:00:00.000Z",
    rolled_back_at: null,
  },
]
