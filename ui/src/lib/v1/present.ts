/** Pure display helpers for v1 data: estimates, budgets, redaction previews, freshness, indicators. */
import type { Analysis, Estimate, Evidence, Indicator, Locality, TransferPreview, TrustClass, VerdictValue } from "./types"

// ---------------------------------------------------------------- estimates

/** Unknown pricing is "unknown", never zero. */
export function formatCost(cost: number | null | undefined, priceKnown: boolean, currency = "USD"): string {
  if (!priceKnown || cost === null || cost === undefined) return "unknown"
  const sym = currency === "USD" ? "$" : currency + " "
  return sym + (cost < 0.01 && cost > 0 ? cost.toFixed(4) : cost.toFixed(2))
}

export const formatTokens = (n: number | null | undefined) => (n === null || n === undefined ? "unknown" : n.toLocaleString("en-US"))

export function formatSeconds(s: number | null | undefined): string {
  if (s === null || s === undefined) return "unknown"
  if (s < 90) return `about ${Math.max(1, Math.round(s))} s`
  return `about ${Math.round(s / 60)} min`
}

export const LOCALITY_LABEL: Record<Locality, string> = { local: "Local model (stays on this PC)", cloud: "Cloud provider (data leaves this PC)" }

export const shortDigest = (d: string | null | undefined) => (d ? d.slice(0, 12) : "-")

// ---------------------------------------------------------------- budget

export interface Budget {
  max_cost?: number
  max_tokens?: number
}

export interface Spend {
  cost: number
  /** True once any counted run had unknown pricing: cost budgets can no longer be verified. */
  costUnknown: boolean
  tokens: number
}

export const NO_SPEND: Spend = { cost: 0, costUnknown: false, tokens: 0 }

export function addUsage(s: Spend, u: Analysis["usage"]): Spend {
  if (!u) return { ...s, costUnknown: true }
  return {
    cost: s.cost + (u.price_known && u.cost !== null ? u.cost : 0),
    costUnknown: s.costUnknown || !u.price_known || u.cost === null,
    tokens: s.tokens + (u.input_tokens ?? 0) + (u.output_tokens ?? 0),
  }
}

/**
 * Whether another run fits the budget. Cloud runs always need a budget; a cost cap cannot be checked when
 * pricing is unknown, and a token cap cannot be checked when the token estimate is unknown.
 */
export function withinBudget(b: Budget, spent: Spend, e: Estimate): { ok: true } | { ok: false; reason: string } {
  const hasCost = b.max_cost !== undefined
  const hasTokens = b.max_tokens !== undefined
  if (e.locality === "cloud" && !hasCost && !hasTokens) return { ok: false, reason: "Set a cost or token budget before sending data to a cloud provider." }
  if (hasCost) {
    if (!e.price_known || e.cost === null) return { ok: false, reason: "The price for this model is unknown, so a cost budget cannot be enforced. Use a token budget instead." }
    if (spent.costUnknown) return { ok: false, reason: "An earlier run had unknown cost, so the remaining cost budget is unknown." }
    if (spent.cost + e.cost > b.max_cost!) return { ok: false, reason: `This run would exceed the cost budget (${formatCost(spent.cost + e.cost, true, e.currency)} of ${formatCost(b.max_cost, true, e.currency)}).` }
  }
  if (hasTokens) {
    if (e.input_tokens === null || e.output_tokens === null) return { ok: false, reason: "The token estimate is unknown, so the token budget cannot be enforced." }
    const need = e.input_tokens + e.output_tokens
    if (spent.tokens + need > b.max_tokens!) return { ok: false, reason: `This run would exceed the token budget (${formatTokens(spent.tokens + need)} of ${formatTokens(b.max_tokens)}).` }
  }
  return { ok: true }
}

// ---------------------------------------------------------------- redaction preview

/** Placeholders the server-side redactor substitutes (foundation §12). */
export const REDACTION_PLACEHOLDERS = ["<user>", "<computer>", "<email>", "<sid>", "<private-ip>", "<redacted>"] as const

export interface Segment {
  text: string
  redacted: boolean
}

/** Splits text so redaction placeholders can be styled; output is plain text segments, never markup. */
export function segmentRedactions(text: string): Segment[] {
  const re = /<(?:user|computer|email|sid|private-ip|redacted)>/g
  const out: Segment[] = []
  let last = 0
  for (const m of text.matchAll(re)) {
    if (m.index > last) out.push({ text: text.slice(last, m.index), redacted: false })
    out.push({ text: m[0], redacted: true })
    last = m.index + m[0].length
  }
  if (last < text.length) out.push({ text: text.slice(last), redacted: false })
  return out
}

export function previewSummary(p: TransferPreview) {
  return {
    digest: p.payload_digest,
    bytes: new TextEncoder().encode(p.preview_text).length,
    lines: p.preview_text ? p.preview_text.split("\n").length : 0,
    placeholders: segmentRedactions(p.preview_text).filter((s) => s.redacted).length,
    sent: [...p.fields_sent],
    redacted: [...p.fields_redacted],
  }
}

// ---------------------------------------------------------------- verdicts and trust

export const VERDICT_LABEL: Record<VerdictValue, string> = {
  likely_legitimate: "Likely legitimate",
  expected_but_risky: "Expected but risky",
  potentially_unwanted: "Potentially unwanted",
  suspicious: "Suspicious",
  likely_malicious: "Likely malicious",
  inconclusive: "Inconclusive",
}

export const TRUST_LABEL: Record<TrustClass, string> = {
  machine_observation: "Machine observation",
  external_claim: "External claim",
  model_interpretation: "Model interpretation",
  user_assertion: "User assertion",
}

export const TRUST_HINT: Record<TrustClass, string> = {
  machine_observation: "Collected by Sentinel on this PC.",
  external_claim: "Reported by an outside source; not verified locally.",
  model_interpretation: "An AI model's reading of other evidence. A second opinion, not proof.",
  user_assertion: "Entered by a person.",
}

// ---------------------------------------------------------------- freshness

const hex = (buf: ArrayBuffer) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("")

/**
 * Same digest as the server's `EvidenceRepo.bundle_digest`: sha256 of canonical JSON of
 * `[[id, digest], …]` for current (non-superseded) evidence, sorted by id.
 */
export async function bundleDigest(evidence: Pick<Evidence, "id" | "digest" | "superseded_by">[]): Promise<string> {
  const rows = evidence
    .filter((e) => !e.superseded_by)
    .map((e) => [e.id, e.digest])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
  const bytes = new TextEncoder().encode(JSON.stringify(rows))
  return hex(await crypto.subtle.digest("SHA-256", bytes))
}

export type Freshness = "current" | "stale" | "unknown"

/**
 * An analysis is current when its evidence digest equals the investigation's current bundle digest, stale
 * when non-model evidence arrived or was superseded after it, unknown otherwise (e.g. only model output
 * was added since).
 */
export function analysisFreshness(a: Pick<Analysis, "evidence_digest" | "created_at">, evidence: Evidence[], currentDigest: string | null): Freshness {
  if (a.evidence_digest && currentDigest && a.evidence_digest === currentDigest) return "current"
  const newer = evidence.some((e) => e.trust_class !== "model_interpretation" && e.created_at > a.created_at)
  return newer ? "stale" : "unknown"
}

/** Cache state for an intel result item. */
export function cacheState(item: { status: string; stale: boolean; expires_at: string | null }, now = Date.now()): "fresh" | "cached" | "stale" {
  if (item.stale || item.status === "stale") return "stale"
  if (item.expires_at && Date.parse(item.expires_at) <= now) return "stale"
  return item.status === "cached" ? "cached" : "fresh"
}

// ---------------------------------------------------------------- indicators

const SHA256 = /^[a-f0-9]{64}$/i
const HOST = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i

export function isPublicIPv4(ip: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip)
  if (!m) return false
  const [a, b, c, d] = m.slice(1).map(Number)
  if ([a, b, c, d].some((n) => n > 255)) return false
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false
  if (a === 100 && b >= 64 && b <= 127) return false
  if (a === 169 && b === 254) return false
  if (a === 172 && b >= 16 && b <= 31) return false
  if (a === 192 && b === 168) return false
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false
  if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false
  if (a === 203 && b === 0 && c === 113) return false
  return true
}

export function isPublicIPv6(ip: string): boolean {
  if (!ip.includes(":") || !/^[0-9a-f:.]+$/i.test(ip)) return false
  const l = ip.toLowerCase()
  // Global unicast is 2000::/3; everything else (loopback, link-local, ULA, mapped, documentation) is not sent.
  return /^[23][0-9a-f]{0,3}:/.test(l) && !l.startsWith("2001:db8") && !l.startsWith("2002:")
}

/** Public, passive-lookup indicators found in evidence data: sha256 hashes, public IPs, host names. Private values are never offered. */
export function extractIndicators(evidence: Pick<Evidence, "data">[]): Indicator[] {
  const seen = new Set<string>()
  const out: Indicator[] = []
  const add = (type: Indicator["type"], value: string) => {
    const v = type === "sha256" || type === "domain" ? value.toLowerCase() : value
    const k = type + ":" + v
    if (seen.has(k)) return
    seen.add(k)
    out.push({ type, value: v })
  }
  const walk = (v: unknown, key: string, depth: number) => {
    if (depth > 6 || v === null || v === undefined) return
    if (typeof v === "string") {
      if (key === "sha256" && SHA256.test(v)) add("sha256", v)
      else if ((key === "ra" || key === "ip" || key === "remote_ip") && (isPublicIPv4(v) || isPublicIPv6(v))) add("ip", v)
      else if ((key === "host" || key === "domain") && HOST.test(v) && !/\.(local|lan|home|internal|localdomain)$/i.test(v)) add("domain", v)
      return
    }
    if (Array.isArray(v)) {
      for (const x of v.slice(0, 500)) walk(x, key, depth + 1)
      return
    }
    if (typeof v === "object") for (const [k, x] of Object.entries(v as Record<string, unknown>)) walk(x, k, depth + 1)
  }
  for (const e of evidence) walk(e.data, "", 0)
  return out
}

// ---------------------------------------------------------------- links

/**
 * Only provider source pages may become links: https, no credentials, no IP literal host. Everything
 * else (URLs extracted from samples, strings, model output) is shown as copyable text.
 */
export function providerSourceHref(url: string | null | undefined): string | null {
  if (!url) return null
  let u: URL
  try {
    u = new URL(url)
  } catch {
    return null
  }
  if (u.protocol !== "https:" || u.username || u.password) return null
  if (/^\[|^\d+\.\d+\.\d+\.\d+$/.test(u.hostname) || !u.hostname.includes(".")) return null
  return u.href
}
