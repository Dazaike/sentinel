import { describe, expect, test } from "bun:test"
import { renderToStaticMarkup } from "react-dom/server"
import { contract2 } from "@/features/__fixtures__/captured/contract2"
import * as T from "@/lib/v1/types"
import { parse } from "@/lib/v1/validate"
import { summarizeRun } from "./plain"
import { SetupCard, type SandboxFixes } from "./setup"

const stubFixes: SandboxFixes = { trigger: async () => undefined, dialog: null, busy: false, error: null, note: null, clearNote: () => undefined }

describe("setup checklist", () => {
  const status = parse(T.sandboxStatus, contract2.sbx_status.body)
  test("shows the four plain steps, their state and a fix button only where the server gave a fix", () => {
    const m = renderToStaticMarkup(<SetupCard status={status} onChanged={() => undefined} fixes={stubFixes} />)
    for (const t of ["Sandboxie-Plus is installed", "The engine is running", "The safe box is ready", "You accept the limits"]) expect(m).toContain(t)
    expect(m).toContain("Start engine")
    expect(m).toContain("I understand")
    expect(m).not.toContain("Prepare safe box") // the box step has no fix until the engine runs
    expect(m).toContain("2 steps left".replace("2", "3"))
  })
  test("a ready setup says so and offers no fix", () => {
    const ready = { ...status, setup: { ...status.setup!, ready: true, steps: status.setup!.steps.map((s) => ({ ...s, status: "pass", fix: null })) } }
    const m = renderToStaticMarkup(<SetupCard status={ready} onChanged={() => undefined} fixes={stubFixes} />)
    expect(m).toContain("Ready")
    expect(m).not.toContain("Start engine")
  })
})

describe("plain-language run summary", () => {
  const report = parse(T.sandboxReportEnvelope, contract2.sbxmock_report.body).report
  test("never says clean or safe, always lists what could not be seen, and recommends a VM when risky", () => {
    const p = summarizeRun(report)
    expect(p.notObserved.length).toBeGreaterThan(0)
    expect(JSON.stringify(p)).not.toMatch(/\b(is clean|is safe|safe to run)\b/i)
    expect(p.risk.tone).toBe(report.risk.level === "high" ? "high" : "med")
    expect(p.escalate.recommended).toBe(report.escalation.recommended || report.risk.level === "high")
  })
  test("an unexecuted report reads as not run", () => {
    const p = summarizeRun({ ...report, executed: false })
    expect(p.ran).toBe(false)
    expect(p.risk.label).toBe("Not run")
  })
})
