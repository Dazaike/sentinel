/** Pure display helpers for v1 data: estimates, budgets, redaction previews, freshness, indicators. */
import { INDICATOR_TYPES, type Analysis, type Estimate, type Evidence, type Indicator, type ReasoningLevel, type ReasoningRecord, type TransferPreview, type TrustClass, type VerdictValue } from "./types"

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

export const LOCALITY_LABEL: Record<"local" | "cloud" | "mixed", string> = {
  local: "Local model (stays on this PC)",
  cloud: "Cloud provider (data leaves this PC)",
  mixed: "Local and cloud models (some data leaves this PC)",
}

export const shortDigest = (d: string | null | undefined) => (d ? d.slice(0, 12) : "-")

// ---------------------------------------------------------------- budget

/** Same shape as the AI `budget` body (null or missing = no cap). */
export interface Budget {
  max_cost?: number | null
  max_tokens?: number | null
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
  const hasCost = b.max_cost !== undefined && b.max_cost !== null
  const hasTokens = b.max_tokens !== undefined && b.max_tokens !== null
  if (e.locality !== "local" && !hasCost && !hasTokens) return { ok: false, reason: "Set a cost or token budget before sending data to a cloud provider." }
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

export interface Segment {
  text: string
  redacted: boolean
}

/**
 * Splits text so redaction placeholders can be styled; output is plain text segments, never markup. The AI
 * preview embeds evidence as JSON with `<`/`>` escaped (`\u003cuser\u003e`), so both forms are matched.
 */
export function segmentRedactions(text: string): Segment[] {
  const re = /(?:<|\\u003c)(?:user|computer|email|sid|private-ip|redacted)(?:>|\\u003e)/g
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

// ---------------------------------------------------------------- reasoning

export const REASONING_LABEL: Record<ReasoningLevel, string> = { off: "Off", low: "Low", medium: "Medium", high: "High", xhigh: "Extra high", max: "Max" }

export const REASONING_HELP = "Lets the model think before it answers. Slower and costlier because the thinking counts as output tokens; it may help with hard or ambiguous cases."

export interface ReasoningSummary {
  /** Label of the requested level. */
  level: string
  /** `off`: not requested; `ignored`: requested but the provider rejected the setting; `applied`: sent to the provider. */
  status: "off" | "ignored" | "applied"
  hasText: boolean
  /** One plain sentence for the metadata / empty state. */
  note: string
}

/** What to tell the user about an analysis's reasoning. The text itself is untrusted model output. */
export function describeReasoning(r: ReasoningRecord): ReasoningSummary {
  const level = REASONING_LABEL[r.requested]
  const hasText = !!r.text
  if (r.requested === "off")
    return { level, status: "off", hasText, note: hasText ? "Reasoning was off, but the model returned its thinking anyway." : "Reasoning was off." }
  if (!r.applied)
    return { level, status: "ignored", hasText, note: "Ignored by this provider: it rejected the reasoning setting, so the request ran without it." }
  return { level, status: "applied", hasText, note: hasText ? "The model's reasoning is shown below." : "Not provided by this model: the setting was sent but no reasoning text came back." }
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

/** Evidence items the AI context includes per mode (sentinel/ai/context.py MODES.max_items). */
export const AI_MODE_MAX_ITEMS: Record<string, number> = { quick: 15, deep: 40 }

/**
 * The `evidence_digest` an AI analysis in `mode` would record now, replicating `ContextBuilder.build`:
 * current (non-superseded) evidence without `ai.*`/`deep.*`, ordered observation-first then by
 * (created_at, id), capped at the mode's item count, then sha256 of canonical JSON of sorted `[[id, digest]]`.
 */
export async function aiContextDigest(evidence: Pick<Evidence, "id" | "digest" | "superseded_by" | "kind" | "created_at">[], mode: string): Promise<string> {
  const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)
  const usable = evidence
    .filter((e) => !e.superseded_by && !e.kind.startsWith("ai.") && !e.kind.startsWith("deep."))
    .sort((a, b) => Number(!a.kind.startsWith("observation.")) - Number(!b.kind.startsWith("observation.")) || cmp(a.created_at, b.created_at) || cmp(a.id, b.id))
    .slice(0, AI_MODE_MAX_ITEMS[mode] ?? AI_MODE_MAX_ITEMS.quick)
  const pairs = usable.map((e) => [e.id, e.digest]).sort((a, b) => cmp(a[0], b[0]) || cmp(a[1], b[1]))
  return hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(pairs))))
}

export type Freshness = "current" | "stale" | "unknown"

/**
 * An AI analysis is current when its `evidence_digest` equals the digest its mode would record for the
 * investigation's evidence now, stale when it differs, unknown when that digest could not be computed
 * (evidence not fully loaded, or no digest recorded).
 */
export function analysisFreshness(a: Pick<Analysis, "evidence_digest">, currentDigest: string | null): Freshness {
  if (!a.evidence_digest || !currentDigest) return "unknown"
  return a.evidence_digest === currentDigest ? "current" : "stale"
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

/**
 * Public, passive-lookup indicators found in evidence data: sha256 hashes, public IPs, host names (from
 * snapshot fields and from intel evidence `indicator` objects). Private values and paths are never offered.
 */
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
  const offer = (type: string, v: string) => {
    if (type === "sha256" && SHA256.test(v)) add("sha256", v)
    else if (type === "ip" && (isPublicIPv4(v) || isPublicIPv6(v))) add("ip", v)
    else if (type === "domain" && HOST.test(v) && !/\.(local|lan|home|internal|localdomain)$/i.test(v)) add("domain", v)
  }
  const KEY_TYPE: Record<string, string> = { sha256: "sha256", ra: "ip", ip: "ip", remote_ip: "ip", host: "domain", domain: "domain" }
  const walk = (v: unknown, key: string, depth: number) => {
    if (depth > 6 || v === null || v === undefined) return
    if (typeof v === "string") {
      if (KEY_TYPE[key]) offer(KEY_TYPE[key], v)
      return
    }
    if (Array.isArray(v)) {
      for (const x of v.slice(0, 500)) walk(x, key, depth + 1)
      return
    }
    if (typeof v !== "object") return
    const o = v as Record<string, unknown>
    if (key === "indicator" && typeof o.type === "string" && typeof o.value === "string") {
      if ((INDICATOR_TYPES as readonly string[]).includes(o.type)) offer(o.type, o.value)
      return
    }
    for (const [k, x] of Object.entries(o)) walk(x, k, depth + 1)
  }
  for (const e of evidence) walk(e.data, "", 0)
  return out
}

// ---------------------------------------------------------------- links

/**
 * Hosts of the intel providers' own source pages, exactly as `sentinel/intel/providers.py` builds them
 * (`www.virustotal.com/gui/…`, `bazaar.abuse.ch/sample/…`, `urlhaus.abuse.ch/url|host/…`,
 * `www.abuseipdb.com/check/…`), plus the apex names of the two `www.` hosts. Exact match only: no other
 * subdomain, no lookalike suffix.
 */
export const PROVIDER_SOURCE_HOSTS: ReadonlySet<string> = new Set([
  "www.virustotal.com",
  "virustotal.com",
  "bazaar.abuse.ch",
  "urlhaus.abuse.ch",
  "www.abuseipdb.com",
  "abuseipdb.com",
])

/**
 * Only provider source pages may become links: https on the default port, no credentials, host in
 * `PROVIDER_SOURCE_HOSTS`. Everything else (URLs extracted from samples, strings, model output, any other
 * https page a provider response might carry) is shown as copyable text.
 */
export function providerSourceHref(url: string | null | undefined): string | null {
  if (!url) return null
  let u: URL
  try {
    u = new URL(url)
  } catch {
    return null
  }
  if (u.protocol !== "https:" || u.username || u.password || u.port) return null
  if (!PROVIDER_SOURCE_HOSTS.has(u.hostname.toLowerCase())) return null
  return u.href
}
