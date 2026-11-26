import { describe, expect, test } from "bun:test"
import type { Evidence } from "@/lib/v1/types"
import { collectMorePlan, digDeeperPlan, removalPlan, REMOVAL_STATEMENT, subjectOf, watchTarget } from "./recommendationPlan"

let n = 0
const ev = (kind: string, data: unknown): Evidence => ({
  id: `ev_${++n}`,
  investigation_id: "inv_x",
  kind,
  source: "test",
  trust_class: "machine_observation",
  observed_at: null,
  data,
  limitations: [],
  provenance: {},
  digest: "d",
  supersedes: null,
  superseded_by: null,
  created_at: "2026-01-01T00:00:00.000Z",
})

const proc = ev("observation.process", { record: { pid: 7, name: "chrome_update.exe", path: "C:\\Users\\me\\AppData\\Roaming\\chrome_update.exe", cmd: "chrome_update.exe --silent" } })
const conn = ev("observation.connection", { record: { pid: 7, name: "chrome_update.exe", ra: "185.10.1.2", rp: 443, host: "" } })
const SHA = "ab".repeat(32)
const autoruns = ev("observation.finding", {
  record: {
    module: { id: "autoruns" },
    key: "Updater | Logon | HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    rows: [{ cells: ["Updater", "Logon", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "(Not verified)", "", "C:\\Temp\\upd.exe", "C:\\Temp\\upd.exe -s", SHA] }],
    flags: [],
  },
})
const service = ev("observation.finding", {
  record: {
    module: { id: "autoruns" },
    key: "SvcX | Services | HKLM\\System\\CurrentControlSet\\Services\\SvcX",
    rows: [{ cells: ["SvcX", "Services", "HKLM\\System\\CurrentControlSet\\Services", "", "", "C:\\Temp\\svcx.exe", "", ""] }],
  },
})

describe("subjectOf", () => {
  test("reads a process snapshot", () => {
    const s = subjectOf({ target: { type: "process", id: "p", label: "l" } }, [proc])
    expect(s.name).toBe("chrome_update.exe")
    expect(s.path).toBe("C:\\Users\\me\\AppData\\Roaming\\chrome_update.exe")
  })

  test("reads an autoruns row: image, hash, registry location", () => {
    const s = subjectOf({ target: { type: "finding", id: "f", label: "l" } }, [autoruns])
    expect(s.path).toBe("C:\\Temp\\upd.exe")
    expect(s.sha256).toBe(SHA)
    expect(s.registry.some((r) => r.startsWith("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"))).toBe(true)
  })

  test("services are recognised by category, tasks likewise", () => {
    const s = subjectOf({ target: { type: "finding", id: "f", label: "l" } }, [service])
    expect(s.services).toEqual(["SvcX"])
  })

  test("superseded evidence is ignored", () => {
    const s = subjectOf({ target: { type: "process", id: "p", label: "l" } }, [{ ...proc, superseded_by: "ev_new" }])
    expect(s.path).toBeNull()
  })
})

describe("watch this", () => {
  test("a hash beats a path, a path beats a name", () => {
    const withHash = subjectOf({ target: { type: "finding", id: "f", label: "l" } }, [autoruns])
    expect(watchTarget({ target: { type: "finding", id: "f", label: "l" } }, withHash)?.kind).toBe("sha256")
    const noHash = subjectOf({ target: { type: "process", id: "p", label: "l" } }, [proc])
    expect(watchTarget({ target: { type: "process", id: "p", label: "l" } }, noHash)).toMatchObject({ kind: "path" })
  })

  test("a connection watches its remote address", () => {
    const s = subjectOf({ target: { type: "connection", id: "c", label: "l" } }, [conn])
    expect(watchTarget({ target: { type: "connection", id: "c", label: "l" } }, s)).toMatchObject({ kind: "ip", value: "185.10.1.2" })
  })

  test("nothing to watch is reported as null, not invented", () => {
    const s = subjectOf({ target: { type: "search", id: "s", label: "l" } }, [])
    expect(watchTarget({ target: { type: "search", id: "s", label: "l" } }, s)).toBeNull()
  })
})

describe("dig deeper and collect more", () => {
  test("a process with an image path registers the file; an artifact opens the static tab", () => {
    const s = subjectOf({ target: { type: "process", id: "p", label: "l" } }, [proc])
    expect(digDeeperPlan({ target: { type: "process", id: "p", label: "l" } }, s)).toMatchObject({ action: "artifact", ref: { file_path: s.path } })
    expect(digDeeperPlan({ target: { type: "artifact", id: "art_x", label: "l" } }, s)).toMatchObject({ action: "tab", tab: "static" })
    expect(digDeeperPlan({ target: { type: "search", id: "s", label: "l" } }, s)).toMatchObject({ action: "tab", tab: "evidence" })
  })

  test("collect more starts whichever evidence is missing", () => {
    const s = subjectOf({ target: { type: "process", id: "p", label: "l" } }, [proc])
    expect(collectMorePlan(s, [proc]).action).toBe("static")
    const staticEv = ev("static.summary", { sha256: SHA })
    expect(collectMorePlan(s, [proc, staticEv])).toMatchObject({ action: "tab", tab: "research" })
    const intelEv = ev("intel.reputation", {})
    expect(collectMorePlan(s, [proc, staticEv, intelEv])).toMatchObject({ action: "tab", tab: "static" })
    const none = subjectOf({ target: { type: "connection", id: "c", label: "l" } }, [conn])
    expect(collectMorePlan(none, [conn, intelEv]).action).toBe("none")
  })
})

describe("how to remove", () => {
  test("names exactly what and where, moves files aside rather than deleting, and states Sentinel deletes nothing", () => {
    const s = subjectOf({ target: { type: "finding", id: "f", label: "l" } }, [autoruns])
    const plan = removalPlan(s)
    expect(plan.found.map((f) => f.label)).toEqual(["File", "Registry", "SHA-256"])
    const move = plan.steps.find((x) => x.title.startsWith("Move it aside"))
    expect(move?.copy).toContain("Move-Item -LiteralPath 'C:\\Temp\\upd.exe'")
    expect(plan.steps.some((x) => /Remove-Item|\bdel\b|sc\.exe delete/i.test(`${x.body} ${x.copy ?? ""}`))).toBe(false)
    expect(REMOVAL_STATEMENT).toMatch(/will not delete/)
  })

  test("a quote in a path cannot break out of the pasted command", () => {
    const s = { ...subjectOf({ target: { type: "process", id: "p", label: "l" } }, []), path: "C:\\x\\it's.exe" }
    expect(removalPlan(s).steps[0].copy).toContain("'C:\\x\\it''s.exe'")
  })

  test("services and tasks get a disable-first step", () => {
    const s = subjectOf({ target: { type: "finding", id: "f", label: "l" } }, [service])
    expect(removalPlan(s).steps.find((x) => x.title.includes("SvcX"))?.body).toMatch(/Disabled/)
  })

  test("nothing identified means no steps", () => {
    expect(removalPlan(subjectOf({ target: { type: "search", id: "s", label: "l" } }, []))).toEqual({ found: [], steps: [] })
  })
})
