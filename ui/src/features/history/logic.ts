/** Pure display logic for the history, behavior and storage screens (tested in features/pass2.test.tsx). */
import { sandboxReport, type Evidence, type FpDecision, type SandboxReport, type TimelineItem } from "@/lib/v1/types"
import { parse } from "@/lib/v1/validate"

export const isPidReuse = (i: Pick<TimelineItem, "correlation">) => i.correlation.basis === "pid_reuse_different_process"

/** How a timeline item relates to the subject, worded as correlation only (never "caused"). */
export function relationText(i: Pick<TimelineItem, "relation" | "correlation">): string {
  if (isPidReuse(i)) return "different process with the same PID (not merged)"
  if (i.relation === "same_identity") return "same identity"
  if (i.relation === "temporal") return `correlated by time${i.correlation.delta_s !== null ? ` (${i.correlation.delta_s} s apart)` : ""}`
  return i.correlation.basis ? `correlated (${i.correlation.basis.replace(/_/g, " ")})` : "attached"
}

/** `sandbox.report` evidence rows whose data validates as a report (others stay visible in the Evidence tab only). */
export function sandboxReports(evidence: Evidence[]): { evidenceId: string; report: SandboxReport }[] {
  const out: { evidenceId: string; report: SandboxReport }[] = []
  for (const e of evidence) {
    if (e.kind !== "sandbox.report" || e.superseded_by) continue
    try {
      out.push({ evidenceId: e.id, report: parse(sandboxReport, e.data) })
    } catch {
      // Shape mismatch: the Evidence tab still shows the row as escaped JSON.
    }
  }
  return out
}

export const FP_DECISION_LABEL: Record<FpDecision, string> = {
  false_positive: "False positive",
  true_positive: "True positive",
  benign_expected: "Benign, expected",
  needs_more_info: "Needs more information",
  inconclusive: "Inconclusive",
}

export function bytes(n: number | null): string {
  if (n === null) return "unknown"
  const u = ["B", "KB", "MB", "GB", "TB"]
  let v = n
  let i = 0
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024
    i++
  }
  return `${i ? v.toFixed(1) : v} ${u[i]}`
}
