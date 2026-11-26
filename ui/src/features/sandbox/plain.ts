/**
 * Plain-language reading of a sandbox run for a non-expert. Pure functions over the server's report and events: nothing
 * is invented here, and nothing says a file is clean or safe. All strings that come from the sample (image names, paths)
 * are returned as data and rendered as escaped React text by the caller.
 */
import type { SandboxEvent, SandboxReport } from "@/lib/v1/types"

export interface PlainRun {
  ran: boolean
  /** One sentence: what happened at the highest level. */
  headline: string
  programs: { count: number; names: string[] }
  files: { created: number; changed: number; deleted: number; examples: string[] }
  /** Writes to autostart or system locations (where malware keeps itself alive). */
  startup: { touched: boolean; count: number; examples: string[] }
  /** Plain statements about what Sentinel could not see. Always non-empty: observation is never complete. */
  notObserved: string[]
  risk: { tone: "high" | "med"; label: string; reasons: string[] }
  escalate: { recommended: boolean; text: string }
}

const COVERAGE_BLIND: Record<string, string> = {
  registry: "Changes to Windows settings (the registry).",
  network: "Network attempts. The network is blocked, so a file that needs the internet looks quiet.",
  module: "Which libraries (DLLs) the programs loaded.",
  enforcement: "Actions the sandbox itself blocked.",
}

const COVERAGE_PARTIAL: Record<string, string> = {
  process: "Programs that started and stopped between two checks (Sentinel looks about once a second).",
  file: "Files that were only read, or created and removed between two checks.",
  registry: "Some registry changes.",
  network: "Some network attempts.",
  module: "Some loaded libraries.",
}

const imageOf = (e: SandboxEvent): string => {
  const t = typeof e.target.image === "string" ? e.target.image : ""
  const p = e.process && typeof e.process.image === "string" ? e.process.image : ""
  return t || p
}

const baseName = (p: string) => p.split(/[\\/]/).filter(Boolean).pop() ?? p

const pathOf = (e: SandboxEvent): string => (typeof e.target.path === "string" ? e.target.path : "")

const countFrom = (summary: string, fallback: number) => {
  const m = /^(\d+)/.exec(summary)
  return m ? Number(m[1]) : fallback
}

export function summarizeRun(report: SandboxReport, events: readonly SandboxEvent[] = []): PlainRun {
  const starts = events.filter((e) => e.kind === "process.start")
  const names = [...new Set(starts.map((e) => baseName(imageOf(e))).filter(Boolean))].slice(0, 12)
  const files = (k: string) => events.filter((e) => e.kind === k)
  const created = files("file.create")
  const changed = files("file.write")
  const deleted = files("file.delete")
  const startHigh = report.highlights.find((h) => h.kind === "persistence_locations")
  const persistEvents = startHigh ? events.filter((e) => startHigh.event_ids.includes(e.id)) : []
  const hlProcs = report.highlights.find((h) => h.kind === "process_activity")

  const notObserved: string[] = []
  for (const [cat, vis] of Object.entries(report.coverage)) {
    if (vis === "none" && COVERAGE_BLIND[cat]) notObserved.push(COVERAGE_BLIND[cat])
    if (vis === "partial" && COVERAGE_PARTIAL[cat]) notObserved.push(COVERAGE_PARTIAL[cat])
  }
  if (report.gaps.some((g) => g.reason === "telemetry_lost" || g.reason === "collector_unhealthy" || g.reason === "sequence_gap")) {
    notObserved.push("Some activity was lost while recording (see the technical details).")
  }
  notObserved.push("Anything the file did after the time limit, or only when it saw a person, a network or another trigger.")

  const high = report.risk.level === "high"
  const reasons = report.risk.factors.map((f) => f.text)
  const risk: PlainRun["risk"] = !report.executed
    ? { tone: "med", label: "Not run", reasons: ["The file never started, so there is nothing to read."] }
    : high
      ? { tone: "high", label: "Risky behaviour seen", reasons }
      : { tone: "med", label: "Nothing alarming seen, not proof it is safe", reasons: ["Quiet is not clean: a file can wait, hide from sandboxes or need the internet."] }

  const dur = report.window?.duration_s
  const headline = report.executed
    ? `The file ran in the sandbox${dur ? ` (up to ${dur} s)` : ""} with the network off.`
    : "The file did not run in this session."

  return {
    ran: report.executed,
    headline,
    programs: { count: starts.length || countFrom(hlProcs?.summary ?? "", 0), names },
    files: {
      created: created.length,
      changed: changed.length,
      deleted: deleted.length,
      examples: [...created, ...changed].map(pathOf).filter(Boolean).slice(0, 8),
    },
    startup: {
      touched: !!startHigh,
      count: startHigh ? countFrom(startHigh.summary, startHigh.event_ids.length) : 0,
      examples: persistEvents.map(pathOf).filter(Boolean).slice(0, 5),
    },
    notObserved,
    risk,
    escalate: {
      recommended: report.escalation.recommended || high,
      text:
        report.escalation.recommendation ||
        "Run it in a virtual machine next. The sandbox shares this PC's Windows kernel, so it is not a virtual machine.",
    },
  }
}

/** Seconds as the label used on the duration presets. */
export const fmtDuration = (s: number) => (s < 60 ? `${s} s` : s % 60 === 0 ? `${s / 60} min` : `${Math.floor(s / 60)} min ${s % 60} s`)

/** Presets offered in step 2 (clamped to the server's limits by the caller). */
export const DURATION_PRESETS: readonly { seconds: number; label: string; hint: string }[] = [
  { seconds: 30, label: "30 seconds", hint: "A quick look: enough for most droppers that act immediately." },
  { seconds: 60, label: "1 minute", hint: "A good default: gives slower files time to start up." },
  { seconds: 300, label: "5 minutes", hint: "For files that wait before they act. Longer runs see more, and give a bad file more time." },
]
