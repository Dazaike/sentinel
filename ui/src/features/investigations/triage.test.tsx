import { afterEach, describe, expect, test } from "bun:test"
import { renderToStaticMarkup } from "react-dom/server"
import { NavContext, type AppNav } from "@/features/shared/nav"
import { setV1Client } from "@/lib/v1/client"
import { fakeClient, jobJson, jsonResponse, type Call } from "@/lib/v1/testkit"
import type { HitTarget } from "@/lib/v1/types"
import { fxInvestigation } from "./__fixtures__/investigation"
import { RowActions } from "./TriageActions"
import { analyzeFile, directTarget, ensureArtifact, filePathOf, fmtBytes, hitActions, investigateHit, searchQuestion } from "./triage"

const ART_ID = "art_" + "0".repeat(28)
const art = {
  id: ART_ID,
  sha256: "a".repeat(64),
  size: 12,
  format: "pe",
  display_name: "x.exe",
  path: "C:\\Temp\\x.exe",
  status: "valid",
  registered_at: "2026-01-01T00:00:00.000Z",
  last_verified_at: "2026-01-01T00:00:00.000Z",
  limitations: [],
}
const invJson = (type: string, id = "inv_new") => ({
  ...JSON.parse(JSON.stringify(fxInvestigation)),
  id,
  target: { type, id: "t", label: "l" },
})

function server() {
  const { client, calls } = fakeClient((c: Call) => {
    const path = new URL(c.url, "http://x").pathname
    if (path.endsWith("/artifacts") && c.method === "POST") return jsonResponse(201, art)
    if (path.includes("/artifacts/")) return jsonResponse(200, art)
    if (path.endsWith("/analysis/static")) return jsonResponse(202, { job: jobJson({ type: "static.analyze" }), estimate: null })
    if (path.endsWith("/investigations/folder")) return jsonResponse(202, { investigation: invJson("folder", "inv_folder"), job: jobJson({ type: "triage.folder" }), estimate: null })
    if (path.endsWith("/investigations")) {
      const target = typeof c.body === "object" && c.body !== null && "target" in c.body ? c.body.target : null
      const type = typeof target === "object" && target !== null && "type" in target && typeof target.type === "string" ? target.type : "process"
      return jsonResponse(201, invJson(type))
    }
    return jsonResponse(404, { error: { code: "not_found", message: "x", request_id: "r" } })
  })
  setV1Client(client)
  return calls
}

afterEach(() => setV1Client(fakeClient(() => jsonResponse(500, {})).client))

describe("hit actions", () => {
  test("which buttons a hit gets follows what it points at", () => {
    const proc: HitTarget = { type: "process", pid: 4 }
    expect(hitActions({ target: proc, file_path: "C:\\a.exe" })).toEqual({ investigate: true, analyze: true, sandbox: true })
    expect(hitActions({ target: proc })).toEqual({ investigate: true, analyze: false, sandbox: false })
    expect(hitActions({ target: { type: "finding", module: "persistence", key: "x" } })).toEqual({ investigate: true, analyze: false, sandbox: false })
    expect(hitActions({ target: { type: "artifact", artifact_id: ART_ID } })).toEqual({ investigate: true, analyze: true, sandbox: true })
    expect(hitActions({ target: { type: "folder", path: "C:\\Temp" } })).toEqual({ investigate: true, analyze: false, sandbox: false })
    expect(hitActions({ target: null })).toEqual({ investigate: false, analyze: false, sandbox: false })
  })

  test("direct targets are the ones the server accepts as given", () => {
    expect(directTarget({ type: "process", pid: 4 })).toEqual({ type: "process", pid: 4 })
    expect(directTarget({ type: "file", path: "C:\\a.exe" })).toBeNull()
    expect(directTarget({ type: "folder", path: "C:\\a" })).toBeNull()
    expect(filePathOf({ target: { type: "file", path: "C:\\a.exe" } })).toBe("C:\\a.exe")
    expect(filePathOf({ target: { type: "process", pid: 1 }, file_path: "C:\\b.exe" })).toBe("C:\\b.exe")
  })

  test("investigating a process hit creates a process investigation", async () => {
    const calls = server()
    expect(await investigateHit({ target: { type: "process", pid: 4, start: "s" } })).toBe("inv_new")
    expect(calls.map((c) => [c.method, new URL(c.url, "http://x").pathname, c.body])).toEqual([["POST", "/api/v1/investigations", { target: { type: "process", pid: 4, start: "s" } }]])
  })

  test("investigating a file hit registers the file, then opens an artifact investigation", async () => {
    const calls = server()
    await investigateHit({ target: { type: "file", path: "C:\\Temp\\x.exe" } })
    expect(calls.map((c) => c.body)).toEqual([{ path: "C:\\Temp\\x.exe" }, { target: { type: "artifact", artifact_id: ART_ID } }])
  })

  test("investigating a folder hit starts a folder scan", async () => {
    const calls = server()
    expect(await investigateHit({ target: { type: "folder", path: "C:\\Temp" } })).toBe("inv_folder")
    expect(calls[0].body).toEqual({ path: "C:\\Temp" })
  })

  test("analyze file starts only basic static analysis, attached to the new investigation", async () => {
    const calls = server()
    const r = await analyzeFile({ artifact_id: null, file_path: "C:\\Temp\\x.exe" })
    expect(r.artifactId).toBe(ART_ID)
    const last = calls[calls.length - 1]
    expect(new URL(last.url, "http://x").pathname).toBe("/api/v1/analysis/static")
    expect(last.body).toEqual({ artifact_id: ART_ID, level: "basic", investigation_id: "inv_new" })
  })

  test("a known artifact is fetched, not re-registered; no file at all is an error", async () => {
    const calls = server()
    await ensureArtifact({ artifact_id: ART_ID })
    expect(calls.map((c) => c.method)).toEqual(["GET"])
    await expect(ensureArtifact({})).rejects.toThrow("no file")
  })
})

describe("labels", () => {
  test("search question comes from the stored snapshot, not the shortened label", () => {
    const snap = { ...fxInvestigation.snapshot!, data: { record: { query: "Is chrome_update.exe safe? " + "x".repeat(300) } } }
    expect(searchQuestion({ ...fxInvestigation, snapshot: snap }).length).toBeGreaterThan(300)
    expect(searchQuestion({ snapshot: null, target: { type: "search", id: "s", label: "Search: hello" } })).toBe("hello")
  })

  test("sizes", () => {
    expect([fmtBytes(5), fmtBytes(2048), fmtBytes(5 * 1024 * 1024), fmtBytes(300 * 1024 * 1024)]).toEqual(["5 B", "2.0 KB", "5.0 MB", "300 MB"])
  })
})

describe("row actions rendering", () => {
  const nav: AppNav = { go() {}, openInvestigation() {}, openSandbox() {}, openScan() {}, newInvestigation() {} }
  const html = (n: React.ReactNode) => renderToStaticMarkup(<NavContext.Provider value={nav}>{n}</NavContext.Provider>)

  test("a process hit with an image path offers all three actions, named for the item", () => {
    const m = html(<RowActions item={{ target: { type: "process", pid: 4 }, file_path: "C:\\a.exe" }} label="a.exe (PID 4)" />)
    expect(m).toContain('aria-label="Investigate a.exe (PID 4)"')
    expect(m).toContain('aria-label="Analyze file a.exe (PID 4)"')
    expect(m).toContain('aria-label="Open a.exe (PID 4) in the sandbox lab"')
  })

  test("a scan line offers only Investigate, and hostile text stays inert", () => {
    const label = '<img src=x onerror="alert(1)">'
    const m = html(<RowActions item={{ target: { type: "finding", module: "persistence", key: "k" } }} label={label} />)
    expect(m).toContain("Investigate")
    expect(m).not.toContain("Analyze file")
    expect(m).not.toMatch(/<img/i)
  })
})
