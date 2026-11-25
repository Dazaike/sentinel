// Contract check: every typed fixture must pass the same runtime validators the client applies to real
// responses, so fixtures cannot drift from LEDGER §8 / foundation shapes unnoticed.
import { describe, expect, test } from "bun:test"
import * as T from "@/lib/v1/types"
import { parse, type Check } from "@/lib/v1/validate"
import { fxAnalysis, fxEstimateCloud, fxEstimateLocal, fxProviders } from "./analysis/__fixtures__/analysis"
import { fxEvidence, fxInvestigation } from "./investigations/__fixtures__/investigation"
import { evidenceVerdict, proposalExpired } from "./investigations/evidence"
import { fxIntelProviders, fxResearch, fxSources } from "./research/__fixtures__/research"
import { fxExceptions, fxExpiredProposal, fxInvalidProposal, fxPreview, fxProposal } from "./rules/__fixtures__/rules"
import { fxArtifact, fxCapabilities, fxImports, fxStatic, fxStrings, fxTools } from "./static/__fixtures__/static"
import { findingTarget, connTarget, procTarget } from "./investigations/targets"

const roundTrip = <V>(check: Check<V>, value: unknown) => parse(check, JSON.parse(JSON.stringify(value)))

describe("fixtures match the contract validators", () => {
  const cases: [string, Check<unknown>, unknown][] = [
    ["investigation", T.investigation, fxInvestigation],
    ...fxEvidence.map((e) => [`evidence ${e.kind}`, T.evidence, e] as [string, Check<unknown>, unknown]),
    ["providers", T.items(T.aiProvider), { items: fxProviders }],
    ["estimate local", T.estimate, fxEstimateLocal],
    ["estimate cloud", T.estimate, fxEstimateCloud],
    ["analysis", T.analysis, fxAnalysis],
    ["intel providers", T.items(T.intelProvider), { items: fxIntelProviders }],
    ["research", T.research, fxResearch],
    ["source", T.intelSource, fxSources[0]],
    ["artifact", T.artifact, fxArtifact],
    ["static", T.staticResult, fxStatic],
    ["strings", T.items(T.staticString), { items: fxStrings }],
    ["imports", T.items(T.staticImport), { items: fxImports }],
    ["capabilities", T.items(T.capability), { items: fxCapabilities }],
    ["tools", T.items(T.tool), { items: fxTools }],
    ["proposals", T.items(T.proposalRecord), { items: [fxProposal, fxExpiredProposal, fxInvalidProposal] }],
    ["preview", T.previewEnvelope, { preview: fxPreview }],
    ["exceptions", T.items(T.ruleException), { items: fxExceptions }],
  ]
  for (const [name, check, value] of cases) test(name, () => expect(() => roundTrip(check, value)).not.toThrow())
})

describe("evidence helpers", () => {
  test("reads a verdict from ai evidence and ignores invalid ones", () => {
    expect(evidenceVerdict(fxEvidence[2])?.verdict).toBe("suspicious")
    expect(evidenceVerdict({ ...fxEvidence[2], data: { result: { verdict: "definitely_malware" } } })).toBeNull()
  })
  test("expired proposals", () => {
    expect(proposalExpired(fxProposal)).toBe(false)
    expect(proposalExpired(fxExpiredProposal)).toBe(true)
    expect(proposalExpired({ status: "expired", expires_at: null })).toBe(true)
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
