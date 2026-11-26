// SYNTHETIC TEST FIXTURES — real AI response shapes captured from AppEnv(DEFAULT_PACKAGES) with a fake provider
// (see ../../__fixtures__/captured/contract.ts). Parsed with the same validators the client uses, so a shape
// drift fails at import. Used only by tests and the opt-in dev fixture mode.
import { contract } from "@/features/__fixtures__/captured/contract"
import * as T from "@/lib/v1/types"
import { parse } from "@/lib/v1/validate"

const body = (k: string) => {
  const r = contract[k]
  if (!r) throw new Error(`missing captured response ${k}`)
  return r.body
}

export const fxProviders = parse(T.items(T.aiProvider), body("ai_providers")).items
export const fxLocalProvider = fxProviders.find((p) => p.locality === "local")!
export const fxCloudProvider = fxProviders.find((p) => p.locality === "cloud")!
export const fxEstimateLocal = parse(T.estimateEnvelope, body("ai_estimate_local")).estimate
export const fxEstimateCloud = parse(T.estimateEnvelope, body("ai_estimate_cloud")).estimate
export const fxEstimateChatCloud = parse(T.estimateEnvelope, body("ai_estimate_chat_cloud")).estimate
export const fxEstimateCompare = parse(T.estimateEnvelope, body("ai_estimate_compare")).estimate
export const fxAnalysis = parse(T.analysis, body("ai_analysis_explain"))
export const fxCompareAnalysis = parse(T.analysis, body("ai_analysis_compare"))
export const fxAnalyses = parse(T.paged(T.analysis), body("ai_analysis_list")).items
export const fxCompareJob = parse(T.job, body("ai_compare_job"))
export const fxChat = parse(T.paged(T.chatMessage), body("ai_chat_list")).items
export const fxUsage = parse(T.usage, body("ai_usage"))

/** A verdict that carries a model proposal (the captured analysis has none). */
export const fxVerdictWithProposal: T.Verdict = {
  ...(T.analysisResult(fxAnalysis) as { kind: "verdict"; value: T.Verdict }).value,
  proposal: {
    type: "rule_exception",
    rule_id: "proc.unsigned",
    match: { sha256: "8d92d43fba911ecec3fe0210bb7b1a3db1ae3b482f62db529298aa8012907217" },
    expires_in_days: 30,
    rationale: "Fixture rationale: known in-house tool.",
    evidence_refs: [],
  },
}
