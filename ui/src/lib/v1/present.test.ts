import { describe, expect, test } from "bun:test"
import {
  addUsage,
  analysisFreshness,
  bundleDigest,
  cacheState,
  extractIndicators,
  formatCost,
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
import { fxEstimateCloud, fxEstimateLocal } from "@/features/analysis/__fixtures__/analysis"
import { fxEvidence, FX_SHA } from "@/features/investigations/__fixtures__/investigation"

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

describe("budget", () => {
  const priced = { ...fxEstimateCloud, price_known: true, cost: 0.4 }
  test("cloud needs a budget", () => {
    expect(withinBudget({}, NO_SPEND, fxEstimateCloud).ok).toBe(false)
    expect(withinBudget({}, NO_SPEND, fxEstimateLocal).ok).toBe(true)
  })
  test("cost budgets cannot be enforced with unknown pricing", () => {
    const r = withinBudget({ max_cost: 1 }, NO_SPEND, fxEstimateCloud)
    expect(r.ok).toBe(false)
    expect(withinBudget({ max_cost: 1 }, NO_SPEND, priced).ok).toBe(true)
  })
  test("retries count earlier usage", () => {
    const spent = addUsage(NO_SPEND, { input_tokens: 2000, output_tokens: 500, cost: 0.4, price_known: true })
    expect(withinBudget({ max_cost: 1 }, spent, priced).ok).toBe(true)
    const twice = addUsage(spent, { input_tokens: 2000, output_tokens: 500, cost: 0.4, price_known: true })
    expect(withinBudget({ max_cost: 1 }, twice, priced).ok).toBe(false)
    expect(withinBudget({ max_tokens: 5000 }, twice, fxEstimateCloud).ok).toBe(false)
    expect(withinBudget({ max_tokens: 10000 }, twice, fxEstimateCloud).ok).toBe(true)
  })
  test("unknown cost in an earlier run blocks cost-budget retries", () => {
    const spent = addUsage(NO_SPEND, { input_tokens: 10, output_tokens: 10, cost: null, price_known: false })
    expect(withinBudget({ max_cost: 5 }, spent, priced).ok).toBe(false)
  })
})

describe("redaction preview", () => {
  test("marks placeholders as segments of plain text", () => {
    expect(segmentRedactions("C:\\Users\\<user>\\x <b>bold</b> <redacted>")).toEqual([
      { text: "C:\\Users\\", redacted: false },
      { text: "<user>", redacted: true },
      { text: "\\x <b>bold</b> ", redacted: false },
      { text: "<redacted>", redacted: true },
    ])
  })
  test("summary counts bytes, lines and redactions of the exact preview", () => {
    const s = previewSummary(fxEstimateCloud.transfer_preview!)
    expect(s.lines).toBe(5)
    expect(s.placeholders).toBe(3)
    expect(s.redacted).toEqual(["process.cmd", "host"])
    expect(s.bytes).toBe(new TextEncoder().encode(fxEstimateCloud.transfer_preview!.preview_text).length)
  })
})

describe("freshness", () => {
  test("bundle digest matches the server definition (sha256 of canonical sorted [[id,digest]])", async () => {
    const d = await bundleDigest([
      { id: "ev_b", digest: "2", superseded_by: null },
      { id: "ev_a", digest: "1", superseded_by: null },
      { id: "ev_c", digest: "3", superseded_by: "ev_d" },
    ])
    const expected = new Bun.CryptoHasher("sha256").update('[["ev_a","1"],["ev_b","2"]]').digest("hex")
    expect(d).toBe(expected)
  })
  test("analysis freshness", () => {
    expect(analysisFreshness({ evidence_digest: "x", created_at: "2026-01-01T00:20:00.000Z" }, fxEvidence, "x")).toBe("current")
    expect(analysisFreshness({ evidence_digest: "x", created_at: "2026-01-01T00:01:00.000Z" }, fxEvidence, "y")).toBe("stale")
    // Only model output is newer than this analysis.
    expect(analysisFreshness({ evidence_digest: "x", created_at: "2026-01-01T00:06:00.000Z" }, fxEvidence, "y")).toBe("unknown")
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
  test("only https provider pages without credentials become links", () => {
    expect(providerSourceHref("https://www.virustotal.com/gui/file/abc")).toBe("https://www.virustotal.com/gui/file/abc")
    expect(providerSourceHref("http://malicious.example/x")).toBeNull()
    expect(providerSourceHref("javascript:alert(1)")).toBeNull()
    expect(providerSourceHref("https://user:pw@example.com/")).toBeNull()
    expect(providerSourceHref("https://93.184.216.34/x")).toBeNull()
    expect(providerSourceHref("not a url")).toBeNull()
    expect(providerSourceHref(null)).toBeNull()
  })
})
