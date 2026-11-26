import type { DeepRunStatus } from "@/lib/v1/types"

/** Decompilation and comparison run status, explained (docs/api/deep.md §1.2, §1.6). */
export const RUN_STATUS: Record<DeepRunStatus, { tone?: "ok" | "med" | "high"; text: string }> = {
  completed: { tone: "ok", text: "Completed." },
  partial: { tone: "med", text: "Partial: the run was cut short (time or size limit); what was produced is shown." },
  cancelled: { tone: "med", text: "Cancelled: results produced before cancellation are kept." },
  blocked: { tone: "high", text: "Blocked: the tool or a file changed, so nothing was produced." },
  failed: { tone: "high", text: "Failed: no usable output." },
}
