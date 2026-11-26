import { describe, expect, test } from "bun:test"
import {
  addUsage,
  aiContextDigest,
  analysisFreshness,
  cacheState,
  extractIndicators,
  formatCost,
  describeReasoning,
  formatSeconds,
  formatTokens,
  isPublicIPv4,
  isPublicIPv6,
  NO_SPEND,
  previewSummary,
  providerSourceHref,
  segmentRedactions,
  withinBudget,
} from "./present"
import * as T from "./types"
import { parse } from "./validate"
import { contract } from "@/features/__fixtures__/captured/contract"
import { fxAnalysis, fxEstimateCloud, fxEstimateLocal } from "@/features/analysis/__fixtures__/analysis"
import { fxEvidence, FX_SHA } from "@/features/investigations/__fixtures__/investigation"

const usage = (input_tokens: number, output_tokens: number, cost: number | null, price_known: boolean) => ({ input_tokens, output_tokens, cost, price_known, estimated: false, attempts: 1 })

describe("estimates", () => {
  test("unknown price and time are shown as unknown, never zero", () => {
    expect(formatCost(null, false)).toBe("unknown")
    expect(formatCost(0.5, false)).toBe("unknown")
    expect(formatCost(0, true)).toBe("$0.00")
    expect(formatCost(0.0042, true)).toBe("$0.0042")
    expect(formatTokens(null)).toBe("unknown")
    expect(formatTokens(12345)).toBe("12,345")
    expect(formatSeconds(null)).toBe("unknown")
    expect(formatSeconds(30)).toBe("about 30 s")
    expect(formatSeconds(600)).toBe("about 10 min")
  })
})

describe("reasoning", () => {
  test("states are told apart: off, ignored by the provider, applied (with or without text)", () => {
    const base = { requested: "high" as const, applied: true, effort: "high", reason: null, text: null, text_truncated: false, tokens: null }
    expect(describeReasoning({ ...base, requested: "off", applied: false, effort: null }).status).toBe("off")
    expect(describeReasoning({ ...base, applied: false, reason: "provider_rejected_parameter" })).toMatchObject({ status: "ignored", level: "High" })
    expect(describeReasoning(base).note).toContain("Not provided by this model")
    expect(describeReasoning({ ...base, text: "x" })).toMatchObject({ status: "applied", hasText: true })
  })
})

describe("budget", () => {
  const priced = { ...fxEstimateCloud, price_known: true, cost: 0.4 }
  test("cloud needs a budget", () => {
    expect(withinBudget({}, NO_SPEND, fxEstimateCloud).ok).toBe(false)
    expect(withinBudget({}, NO_SPEND, fxEstimateLocal).ok).toBe(true)
  })
  test("cost budgets cannot be enforced with unknown pricing", () => {
    const r = withinBudget({ max_cost: 1 }, NO_SPEND, { ...fxEstimateCloud, price_known: false, cost: null })
    expect(r.ok).toBe(false)
    expect(withinBudget({ max_cost: 1 }, NO_SPEND, priced).ok).toBe(true)
  })
  test("retries count earlier usage", () => {
    const spent = addUsage(NO_SPEND, usage(2000, 500, 0.4, true))
    expect(withinBudget({ max_cost: 1 }, spent, priced).ok).toBe(true)
    const twice = addUsage(spent, usage(2000, 500, 0.4, true))
    expect(withinBudget({ max_cost: 1 }, twice, priced).ok).toBe(false)
    expect(withinBudget({ max_tokens: 5000 }, twice, fxEstimateCloud).ok).toBe(false)
    expect(withinBudget({ max_tokens: 10000 }, twice, fxEstimateCloud).ok).toBe(true)
  })
  test("unknown cost in an earlier run blocks cost-budget retries", () => {
    const spent = addUsage(NO_SPEND, usage(10, 10, null, false))
    expect(withinBudget({ max_cost: 5 }, spent, priced).ok).toBe(false)
  })
})

describe("redaction preview", () => {
  test("marks placeholders (raw and JSON-escaped) as segments of plain text", () => {
    expect(segmentRedactions("C:\\Users\\<user>\\x <b>bold</b> <redacted>")).toEqual([
      { text: "C:\\Users\\", redacted: false },
      { text: "<user>", redacted: true },
      { text: "\\x <b>bold</b> ", redacted: false },
      { text: "<redacted>", redacted: true },
    ])
    expect(segmentRedactions('"--password=\\u003credacted\\u003e"')).toEqual([
      { text: '"--password=', redacted: false },
      { text: "\\u003credacted\\u003e", redacted: true },
      { text: '"', redacted: false },
    ])
  })
  test("summary of the real (captured) cloud preview counts its redaction marks", () => {
    const p = fxEstimateCloud.transfer_preview!
    const s = previewSummary(p)
    expect(p.redacted).toBe(true)
    expect(s.placeholders).toBeGreaterThan(0)
    expect(s.redacted).toEqual(p.fields_redacted)
    expect(s.bytes).toBe(new TextEncoder().encode(p.preview_text).length)
  })
})

describe("freshness", () => {
  test("aiContextDigest reproduces the evidence_digest the real AI package recorded", async () => {
    const all = parse(T.paged(T.evidence), contract.investigation_evidence.body).items
    // The captured explain ran when only the snapshot existed; intel and AI evidence came later.
    const atExplainTime = all.filter((e) => e.kind.startsWith("observation."))
    expect(await aiContextDigest(atExplainTime, "quick")).toBe(fxAnalysis.evidence_digest!)
    // Evidence present when the analysis was created (its own ai.interpretation is excluded by kind).
    expect(await aiContextDigest(all.filter((e) => e.created_at <= fxAnalysis.created_at || e.kind.startsWith("ai.")), "quick")).toBe(fxAnalysis.evidence_digest!)
    const now = await aiContextDigest(all, "quick")
    expect(analysisFreshness(fxAnalysis, now)).toBe("stale")
    expect(analysisFreshness(fxAnalysis, fxAnalysis.evidence_digest)).toBe("current")
    expect(analysisFreshness(fxAnalysis, null)).toBe("unknown")
  })
  test("intel cache state", () => {
    expect(cacheState({ status: "ok", stale: false, expires_at: "2099-01-01T00:00:00Z" })).toBe("fresh")
    expect(cacheState({ status: "cached", stale: false, expires_at: null })).toBe("cached")
    expect(cacheState({ status: "ok", stale: true, expires_at: null })).toBe("stale")
    expect(cacheState({ status: "ok", stale: false, expires_at: "2020-01-01T00:00:00Z" })).toBe("stale")
  })
})

describe("indicators", () => {
  test("offers hashes, public IPs and host names; never private addresses or paths", () => {
    const got = extractIndicators([
      ...fxEvidence,
      { data: { record: { ra: "10.0.0.5", host: "printer.local", path: "C:\\x.exe" } } },
      { data: { record: { ra: "93.184.216.34", host: "Example.COM" } } },
      { data: { record: { ra: "2606:2800:220:1::1" } } },
      { data: { record: { ra: "fe80::1" } } },
    ])
    expect(got).toEqual([
      { type: "sha256", value: FX_SHA },
      { type: "ip", value: "93.184.216.34" },
      { type: "domain", value: "example.com" },
      { type: "ip", value: "2606:2800:220:1::1" },
    ])
  })
  test("address classification", () => {
    for (const ip of ["10.1.1.1", "192.168.0.1", "172.20.0.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "203.0.113.9"]) expect(isPublicIPv4(ip)).toBe(false)
    expect(isPublicIPv4("8.8.8.8")).toBe(true)
    expect(isPublicIPv6("::1")).toBe(false)
    expect(isPublicIPv6("fd00::1")).toBe(false)
    expect(isPublicIPv6("2001:db8::1")).toBe(false)
    expect(isPublicIPv6("2a00:1450:4001::1")).toBe(true)
  })
})

describe("links", () => {
  test("only https pages on the intel providers' own hosts become links", () => {
    for (const ok of [
      "https://www.virustotal.com/gui/file/abc",
      "https://bazaar.abuse.ch/sample/" + "a".repeat(64) + "/",
      "https://urlhaus.abuse.ch/host/example.test/",
      "https://urlhaus.abuse.ch/url/12345/",
      "https://www.abuseipdb.com/check/203.0.113.10",
      "https://virustotal.com/gui/domain/example.test",
    ])
      expect(providerSourceHref(ok)).toBe(ok)
    expect(providerSourceHref("https://WWW.VirusTotal.com/gui/file/abc")).toBe("https://www.virustotal.com/gui/file/abc")
  })
  test("every other URL stays plain text", () => {
    for (const bad of [
      "https://example.com/report",
      "https://evil.example/https://www.virustotal.com/",
      "https://www.virustotal.com.evil.example/gui/file/abc",
      "https://virustotal.com.evil.example/",
      "https://evilvirustotal.com/gui/file/abc",
      "https://sub.www.virustotal.com/gui/file/abc",
      "https://abuse.ch/",
      "https://evil.abuse.ch/sample/x/",
      "https://www.virustotal.com:8443/gui/file/abc",
      "http://www.virustotal.com/gui/file/abc",
      "http://malicious.example/x",
      "javascript:alert(1)",
      "https://user:pw@www.virustotal.com/",
      "https://93.184.216.34/x",
      "not a url",
    ])
      expect(providerSourceHref(bad)).toBeNull()
    expect(providerSourceHref(null)).toBeNull()
    expect(providerSourceHref(undefined)).toBeNull()
  })
})
