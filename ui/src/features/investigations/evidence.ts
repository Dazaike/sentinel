/** Pure helpers over investigation evidence (no React). */
import { contradiction as contradictionCheck, CONFIDENCE, VERDICTS, type Evidence, type InvestigationStatus, type Verdict } from "@/lib/v1/types"
import { arr, InvalidResponseError, nullable, obj, oneOf, parse, str, unknownValue, withDefault } from "@/lib/v1/validate"

export const STATUS_LABEL: Record<InvestigationStatus, string> = { open: "Open", in_progress: "In review", closed: "Closed" }

export const asRecord = (v: unknown): Record<string, unknown> | null => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null)

/** Scalar as display text; objects and arrays are not scalars. */
export const scalarText = (v: unknown) => (typeof v === "string" ? v : typeof v === "number" || typeof v === "boolean" ? String(v) : null)

/** `ai.interpretation` evidence data (docs/api/ai.md "Analysis"): a summary that points at the full analysis. */
const aiInterpretationData = obj({
  analysis_id: str,
  status: withDefault(str, ""),
  verdict: oneOf(VERDICTS),
  confidence: oneOf(CONFIDENCE),
  summary: withDefault(str, ""),
  provider_id: withDefault(nullable(str), null),
  model: withDefault(nullable(str), null),
  locality: withDefault(nullable(str), null),
  evidence_digest: withDefault(nullable(str), null),
  evidence_refs: withDefault(arr(str), []),
})

export function aiInterpretation(e: Evidence) {
  if (e.kind !== "ai.interpretation") return null
  try {
    return parse(aiInterpretationData, e.data, "$.data")
  } catch (err) {
    if (err instanceof InvalidResponseError) return null
    throw err
  }
}

/** `intel.reputation` evidence data (docs/api/intel.md §4). */
const intelData = obj({
  research_id: withDefault(nullable(str), null),
  indicator: withDefault(nullable(obj({ type: str, value: str })), null),
  results: withDefault(arr(unknownValue), []),
  sources: withDefault(arr(unknownValue), []),
  contradictions: withDefault(arr(unknownValue), []),
})

export function intelEvidence(e: Evidence) {
  if (!e.kind.startsWith("intel.")) return null
  try {
    return parse(intelData, e.data, "$.data")
  } catch (err) {
    if (err instanceof InvalidResponseError) return null
    throw err
  }
}

export interface Contradiction {
  text: string
  refs: string[]
  source: string
}

/** Plain-text description of a provider disagreement (`flagged_by` vs `not_flagged_by`), or the raw value. */
export function contradictionText(c: unknown): string {
  try {
    const x = parse(contradictionCheck, c)
    const who = (l: { provider: string; stale: boolean }[]) => l.map((p) => p.provider + (p.stale ? " (stale)" : "")).join(", ") || "nobody"
    return `${x.indicator.type} ${x.indicator.value}: flagged by ${who(x.flagged_by)}; not flagged by ${who(x.not_flagged_by)}.${x.note ? " " + x.note : ""}`
  } catch (err) {
    if (!(err instanceof InvalidResponseError)) throw err
    return scalarText(c) ?? JSON.stringify(c)
  }
}

/** Contradictory evidence and unknowns gathered from the latest verdict and from current evidence rows. */
export function collectContradictions(evidence: Evidence[], latest: Verdict | null): { contradictions: Contradiction[]; unknowns: string[] } {
  const contradictions: Contradiction[] = []
  const unknowns: string[] = []
  if (latest) {
    for (const c of latest.claims) if (c.stance === "contradicts") contradictions.push({ text: c.text, refs: c.evidence_refs, source: "AI claim" })
    for (const c of latest.contrary_evidence) contradictions.push({ text: c.text, refs: c.evidence_refs, source: "AI contrary evidence" })
    unknowns.push(...latest.unknowns)
  }
  for (const e of evidence) {
    const d = asRecord(e.data)
    if (!d || e.superseded_by) continue
    if (Array.isArray(d.contradictions)) for (const c of d.contradictions.slice(0, 50)) contradictions.push({ text: contradictionText(c), refs: [e.id], source: e.kind })
    if (Array.isArray(d.missing_fields)) for (const m of d.missing_fields) if (typeof m === "string") unknowns.push(`${e.kind}: ${m} was not available`)
  }
  return { contradictions, unknowns }
}

/** Local file paths and artifact ids mentioned in evidence (candidates for static analysis). */
export function artifactHints(evidence: Evidence[]): { paths: string[]; artifactIds: string[] } {
  const paths = new Set<string>()
  const ids = new Set<string>()
  for (const e of evidence) {
    const d = asRecord(e.data)
    if (!d) continue
    const p = asRecord(d.record)?.path
    if (typeof p === "string" && /^[A-Za-z]:\\/.test(p)) paths.add(p)
    for (const v of [d.artifact_id, asRecord(d.target)?.artifact_id, asRecord(d.artifact)?.id])
      if (typeof v === "string" && /^art_[0-9a-f]{28}$/.test(v)) ids.add(v)
  }
  return { paths: [...paths], artifactIds: [...ids] }
}

/** Proposals past `expires_at` cannot be previewed or accepted, whatever their stored status says. */
export function proposalExpired(p: { status: string; expires_at: string | null }, now = Date.now()) {
  return p.status === "expired" || (p.expires_at !== null && Date.parse(p.expires_at) <= now)
}
