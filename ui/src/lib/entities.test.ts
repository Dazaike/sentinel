import { describe, expect, test } from "bun:test"
import { extractEntities, splitLine } from "./entities"

describe("extractEntities", () => {
  test("finds a quoted path with spaces and stops at the program, not its arguments", () => {
    const e = extractEntities('SteelSeriesGG = "C:\\Program Files\\SteelSeries\\GG\\SteelSeriesGGEZ.exe" -dataPath="C:\\ProgramData\\SteelSeries\\GG" -auto=true')
    expect(e.paths).toEqual(["C:\\Program Files\\SteelSeries\\GG\\SteelSeriesGGEZ.exe"])
  })

  test("keeps the first program when a mangled line repeats its path", () => {
    const e = extractEntities("eM Client.lnk -> C:\\Program Files (x86)\\eM Client\\MailClient.exe Files (x86)\\eM Client\\MailClient.exe /startup")
    expect(e.paths[0]).toBe("C:\\Program Files (x86)\\eM Client\\MailClient.exe")
  })

  test("ignores paths that are not programs and unexpanded variables", () => {
    expect(extractEntities("notepad.exe -> %windir%\\System32\\taskkill.exe").paths).toEqual([])
    expect(extractEntities("C:\\Users\\alice\\Documents\\notes.txt").paths).toEqual([])
  })

  test("extracts hashes of each length, lower-cased and de-duplicated, without matching inside longer hex", () => {
    const sha = "A".repeat(64)
    const e = extractEntities(`${sha} ${sha.toLowerCase()} ${"b".repeat(40)} ${"c".repeat(32)} ${"d".repeat(65)}`)
    expect(e.hashes).toEqual(["a".repeat(64), "b".repeat(40), "c".repeat(32)])
  })

  test("rejects out-of-range IPv4 and keeps URLs and registry keys", () => {
    const e = extractEntities("beacon 185.12.4.9 and 999.1.1.1 via https://evil.example/a?b=1 key HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run")
    expect(e.ips).toEqual(["185.12.4.9"])
    expect(e.urls).toEqual(["https://evil.example/a?b=1"])
    expect(e.regKeys).toEqual(["HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"])
  })
})

describe("splitLine", () => {
  test("splits name = value and name -> target, otherwise null", () => {
    expect(splitLine("  Tool = b.exe -x")).toEqual({ name: "Tool", sep: "=", value: "b.exe -x" })
    expect(splitLine("notepad.exe -> C:\\x\\y.exe")).toEqual({ name: "notepad.exe", sep: "->", value: "C:\\x\\y.exe" })
    expect(splitLine("just text")).toBeNull()
  })
})
