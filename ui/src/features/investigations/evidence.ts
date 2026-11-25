/** Pure helpers over investigation evidence (no React). */
import { verdict as verdictCheck, type Evidence, type InvestigationStatus, type Verdict } from "@/lib/v1/types"
import { InvalidResponseError, parse } from "@/lib/v1/validate"

export const STATUS_LABEL: Record<InvestigationStatus, string> = { open: "Open", in_progress: "In review", closed: "Closed" }

export const asRecord = (v: unknown): Record<string, unknown> | null => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null)

/** Scalar as display text; objects and arrays are not scalars. */
export const scalarText = (v: unknown) => (typeof v === "string" ? v : typeof v === "number" || typeof v === "boolean" ? String(v) : null)

/** Verdict carried by an `ai.*` evidence row, if one of the usual places holds a valid verdict. */
export function evidenceVerdict(e: Evidence): Verdict | null {
  const d = asRecord(e.data)
  if (!d) return null
  for (const candidate of [d.result, d.verdict, d]) {
    if (!asRecord(candidate)) continue
    try {
      return parse(verdictCheck, candidate)
    } catch (err) {
      if (!(err instanceof InvalidResponseError)) throw err
    }
  }
  return null
}

export interface Contradiction {
  text: string
  refs: string[]
  source: string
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
    if (Array.isArray(d.contradictions))
      for (const c of d.contradictions.slice(0, 50)) contradictions.push({ text: scalarText(c) ?? JSON.stringify(c), refs: [e.id], source: e.kind })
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
