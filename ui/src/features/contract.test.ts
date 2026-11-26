// Contract check: every response captured from the real merged backends (AppEnv with DEFAULT_PACKAGES, fake
// transport) and every complete JSON example in docs/api/{ai,intel,rules}.md must pass the same validators the
// client applies, and error answers must parse into the typed errors the UI renders.
import { describe, expect, test } from "bun:test"
import { describeError, fieldErrors, parseErrorEnvelope } from "@/lib/v1/errors"
import * as T from "@/lib/v1/types"
import { obj, parse, unknownValue, type Check } from "@/lib/v1/validate"
import { contract } from "./__fixtures__/captured/contract"
import * as docs from "./__fixtures__/captured/docs-examples"
import { fxEvidence, fxInvestigation } from "./investigations/__fixtures__/investigation"
import { aiInterpretation, collectContradictions, contradictionText, intelEvidence, proposalExpired } from "./investigations/evidence"
import { connTarget, findingTarget, procTarget } from "./investigations/targets"
import { fxExpiredProposal, fxProposal, fxUnsupportedProposal } from "./rules/__fixtures__/rules"

const C = (c: Check<unknown>) => c

/** Which validator each captured success response must pass. */
const CHECKS: Record<string, Check<unknown>> = {
  features: C(T.features),
  settings: C(T.settings),
  investigation_create: C(T.investigation),
  investigation_evidence: C(T.paged(T.evidence)),
  jobs_for_investigation: C(T.paged(T.job)),
  job_get_completed: C(T.job),
  job_events_poll: C(T.jobEventsPage),
  audit: C(T.paged(T.auditEvent)),
  ai_provider_create_local: C(T.aiProvider),
  ai_provider_create_local2: C(T.aiProvider),
  ai_provider_create_cloud: C(T.aiProvider),
  ai_providers: C(T.items(T.aiProvider)),
  ai_estimate_local: C(T.estimateEnvelope),
  ai_estimate_cloud: C(T.estimateEnvelope),
  ai_estimate_chat_cloud: C(T.estimateEnvelope),
  ai_estimate_compare: C(T.estimateEnvelope),
  ai_explain_local_accepted: C(T.accepted),
  ai_explain_cloud_accepted: C(T.accepted),
  ai_approval_cloud: C(T.approvalEnvelope),
  ai_analysis_explain: C(T.analysis),
  ai_analysis_compare: C(T.analysis),
  ai_analysis_list: C(T.paged(T.analysis)),
  ai_chat_accepted: C(T.chatAccepted),
  ai_chat_list: C(T.paged(T.chatMessage)),
  ai_compare_accepted: C(T.accepted),
  ai_compare_job: C(T.job),
  ai_usage: C(T.usage),
  intel_config_vt: C(T.intelProvider),
  intel_providers: C(T.items(T.intelProvider)),
  intel_approval: C(T.approvalEnvelope),
  intel_research_accepted: C(T.researchAccepted),
  intel_research_job: C(T.job),
  intel_research: C(T.research),
  intel_source: C(T.intelSource),
  rules_proposal_create: C(T.proposalRecord),
  rules_proposal_unsupported: C(T.proposalRecord),
  rules_proposals_for_investigation: C(T.paged(T.proposalRecord)),
  rules_preview: C(T.previewEnvelope),
  rules_accept_approval: C(T.approvalEnvelope),
  rules_accept: C(T.acceptResult),
  rules_exceptions: C(T.paged(T.ruleException)),
  rules_rollback_approval: C(T.approvalEnvelope),
  rules_rollback: C(T.rollbackResult),
  rules_catalog: C(obj({ revision: unknownValue, items: unknownValue })),
  static_artifact_register: C(T.artifact),
  static_bad_register: C(T.artifact),
  static_analyze_accepted: C(T.accepted),
  static_advanced_accepted: C(T.accepted),
  static_bad_accepted: C(T.accepted),
  static_job: C(T.job),
  static_unsupported_job: C(T.job),
  static_result: C(T.staticResult),
  static_unsupported_result: C(T.staticResult),
  static_strings: C(T.paged(T.staticString)),
  static_strings_url: C(T.paged(T.staticString)),
  static_imports: C(T.paged(T.staticImport)),
  static_capabilities: C(T.paged(T.capability)),
  static_tools: C(T.paged(T.tool)),
  static_tool_get: C(T.tool),
}

describe("static error answers", () => {
  test("not analysed yet, rejected tool path and unconfigured tool test", () => {
    const expected: Record<string, string> = { static_not_yet: "not_found", static_tool_config_bad: "validation_failed", static_tool_test_unconfigured: "feature_unavailable" }
    for (const [k, code] of Object.entries(expected)) expect(parseErrorEnvelope(contract[k].status, contract[k].body, null).code).toBe(code)
    expect(fieldErrors(parseErrorEnvelope(422, contract.static_tool_config_bad.body, null))[0].code).toBe("unexpected_tool_name")
  })
  test("unsupported file result keeps its error and has no PE data", () => {
    const r = parse(T.staticResult, contract.static_unsupported_result.body)
    expect(r.status).toBe("unsupported")
    expect(r.pe).toBeNull()
    expect(r.error?.code).toBe("unsupported_format")
  })
})

describe("captured real responses pass the client validators", () => {
  for (const [name, r] of Object.entries(contract)) {
    if (r.status >= 400) continue
    test(name, () => {
      const check = CHECKS[name]
      expect(check).toBeDefined()
      expect(() => parse(check, r.body)).not.toThrow()
    })
  }
})

describe("captured error answers become actionable typed errors", () => {
  const errors = Object.entries(contract).filter(([, r]) => r.status >= 400)
  test("all error answers use the foundation envelope", () => {
    expect(errors.length).toBeGreaterThan(0)
    for (const [, r] of errors) expect(parseErrorEnvelope(r.status, r.body, null).code).not.toBe("http_error")
  })
  test("AI approval_required carries the approval_request", () => {
    const e = parseErrorEnvelope(403, contract.ai_explain_cloud_no_approval.body, null)
    expect(e.code).toBe("approval_required")
    expect(() => parse(T.approvalRequest, e.details?.approval_request)).not.toThrow()
  })
  test("intel approval_required carries the exact preview", () => {
    const e = parseErrorEnvelope(403, contract.intel_research_approval_required.body, null)
    const d = parse(T.intelApprovalNeeded, e.details)
    expect(d.action).toBe("intel.lookup")
    const p = parse(T.intelPreview, d.preview)
    expect(p.requests.length).toBeGreaterThan(0)
    expect(p.never_sent.length).toBeGreaterThan(0)
  })
  test("rules 409 not_open and 422 rule_not_exceptable are explained", () => {
    const conflict = describeError(parseErrorEnvelope(409, contract.rules_accept_again_conflict.body, null))
    expect(conflict.reason).toBe("not_open")
    expect(conflict.message).toContain("already decided")
    const ne = parseErrorEnvelope(422, contract.rules_proposal_not_exceptable.body, null)
    expect(fieldErrors(ne).map((f) => f.code)).toEqual(["rule_not_exceptable"])
    expect(describeError(ne).fields[0].message).toContain("command line")
    const wild = fieldErrors(parseErrorEnvelope(422, contract.rules_proposal_invalid.body, null))
    expect(wild.map((f) => f.code)).toContain("wildcard")
  })
  test("rules accept without approval is approval_required", () => {
    expect(parseErrorEnvelope(403, contract.rules_accept_no_approval.body, null).code).toBe("approval_required")
  })
  test("stale preview and rule revision conflicts have next steps", () => {
    for (const reason of ["stale_preview", "rule_revision_changed", "proposal_expired", "duplicate_exception", "not_active"]) {
      const d = describeError(parseErrorEnvelope(409, { error: { code: "conflict", message: "x", request_id: "r", details: { reason } } }, null))
      expect(d.message).not.toBe("x")
    }
  })
})

describe("docs examples pass the client validators", () => {
  const cases: [string, Check<unknown>, unknown][] = [
    ["ai provider", C(T.aiProvider), docs.aiProviderDoc],
    ["ai estimate", C(T.estimateEnvelope), docs.aiEstimateDoc],
    ["ai analysis", C(T.analysis), docs.aiAnalysisDoc],
    ["ai usage", C(T.usage), docs.aiUsageDoc],
    ["intel provider", C(T.intelProvider), docs.intelProviderDoc],
    ["intel research", C(T.research), docs.intelResearchDoc],
    ["intel source", C(T.intelSource), docs.intelSourceDoc],
    ["rules proposal record", C(T.proposalRecord), docs.rulesProposalDoc],
    ["rules exception", C(T.ruleException), docs.rulesExceptionDoc],
    ["static result (docs §1.2)", C(T.staticResult), docs.staticResultDoc],
    ["static strings (docs §1.3)", C(T.paged(T.staticString)), docs.staticStringsDoc],
    ["static imports (docs §1.4)", C(T.paged(T.staticImport)), docs.staticImportsDoc],
    ["static tools (docs §1.6)", C(T.paged(T.tool)), docs.staticToolsDoc],
  ]
  for (const [name, check, value] of cases) test(name, () => expect(() => parse(check, value)).not.toThrow())
  test("docs analysis result is a valid verdict", () => {
    expect(T.analysisResult(parse(T.analysis, docs.aiAnalysisDoc)).kind).toBe("verdict")
  })
})

describe("kind-specific analysis results", () => {
  test("chat analyses parse as chat; stored legacy ai.compare analyses stay loadable but are not interpreted", () => {
    const list = parse(T.paged(T.analysis), contract.ai_analysis_list.body).items
    const kinds = Object.fromEntries(list.map((a) => [a.kind, T.analysisResult(a).kind]))
    expect(kinds).toEqual({ "ai.explain": "verdict", "ai.chat": "chat", "ai.compare": "none" })
  })
  test("analyses and chat answers from before reasoning levels read as reasoning off", () => {
    const list = parse(T.paged(T.analysis), contract.ai_analysis_list.body).items
    expect(list.every((a) => a.reasoning.requested === "off" && a.reasoning.text === null)).toBe(true)
    expect(parse(T.paged(T.chatMessage), contract.ai_chat_list.body).items.every((m) => m.reasoning === null)).toBe(true)
  })
  test("a stored reasoning record keeps text, tokens and the rejection reason", () => {
    const a = parse(T.analysis, { ...(contract.ai_analysis_explain.body as object), reasoning: { requested: "high", applied: false, effort: null, reason: "provider_rejected_parameter", text: "t", tokens: 7 } })
    expect(a.reasoning).toEqual({ requested: "high", applied: false, effort: null, reason: "provider_rejected_parameter", text: "t", text_truncated: false, tokens: 7 })
  })
  test("an invented verdict value is reported invalid, never rendered", () => {
    expect(T.analysisResult({ kind: "ai.explain", result: { verdict: "confirmed_malicious" } }).kind).toBe("invalid")
  })
})

describe("hand fixtures (hostile strings) still match real shapes", () => {
  test("investigation and evidence", () => {
    expect(() => parse(T.investigation, fxInvestigation)).not.toThrow()
    for (const e of fxEvidence) expect(() => parse(T.evidence, e)).not.toThrow()
  })
  test("ai.interpretation data parses like the captured evidence", () => {
    const real = parse(T.paged(T.evidence), contract.investigation_evidence.body).items.find((e) => e.kind === "ai.interpretation")!
    expect(aiInterpretation(real)?.analysis_id).toMatch(/^an_/)
    expect(aiInterpretation(fxEvidence[2])?.verdict).toBe("suspicious")
  })
  test("intel evidence and contradictions", () => {
    const real = parse(T.paged(T.evidence), contract.investigation_evidence.body).items.find((e) => e.kind === "intel.reputation")!
    expect(intelEvidence(real)?.results.length).toBeGreaterThan(0)
    const { contradictions } = collectContradictions(fxEvidence, null)
    expect(contradictions[0].text).toContain("flagged by malwarebazaar; not flagged by virustotal")
    expect(contradictionText("plain")).toBe("plain")
  })
})

describe("proposal states", () => {
  test("expiry and unsupported", () => {
    expect(proposalExpired(fxProposal)).toBe(false)
    expect(proposalExpired(fxExpiredProposal)).toBe(true)
    expect(proposalExpired({ status: "expired", expires_at: null })).toBe(true)
    expect(fxUnsupportedProposal.status).toBe("unsupported")
    expect(fxUnsupportedProposal.validation.ok).toBe(false)
    expect(fxUnsupportedProposal.semantics).toBeNull()
  })
})

describe("explain targets", () => {
  test("process includes creation time when known", () => {
    expect(procTarget({ pid: 42, start: "2026-01-01T00:00:00" })).toEqual({ target: { type: "process", pid: 42, start: "2026-01-01T00:00:00" } })
    expect(procTarget({ pid: 42, start: null })).toEqual({ target: { type: "process", pid: 42 } })
  })
  test("connection uses the schema's lowercase protocol and drops invalid ports", () => {
    expect(connTarget({ pid: 7, proto: "TCP", la: "10.0.0.2", lp: 50000, ra: "93.184.216.34", rp: 443 })).toEqual({
      target: { type: "connection", pid: 7, proto: "tcp", la: "10.0.0.2", lp: 50000, ra: "93.184.216.34", rp: 443 },
    })
    expect(connTarget({ pid: 7, proto: "udp", la: "0.0.0.0", lp: 5353, ra: "", rp: 0 })).toEqual({
      target: { type: "connection", pid: 7, proto: "udp", la: "0.0.0.0", lp: 5353, rp: 0 },
    })
  })
  test("finding limits", () => {
    expect(findingTarget("persistence", "Run key x")).toEqual({ target: { type: "finding", module: "persistence", key: "Run key x" } })
    expect("unavailable" in findingTarget("persistence", "x".repeat(1001))).toBe(true)
    expect("unavailable" in findingTarget("Bad-Module", "x")).toBe(true)
  })
})
