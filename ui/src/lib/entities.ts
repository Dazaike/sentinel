/**
 * Pulls the things worth investigating out of one line of scan output (file paths, hashes, addresses, URLs, registry
 * keys). Pure text matching; the line is untrusted data and nothing here fetches or opens anything.
 */
export interface Entities {
  paths: string[]
  hashes: string[]
  ips: string[]
  urls: string[]
  regKeys: string[]
}

const EXEC_EXT = "exe|dll|sys|scr|cpl|ocx|drv|msi|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta|lnk|jar|py|ahk"
// A drive path up to the first program extension (spaces allowed: "C:\Program Files\..."). The path ends at that
// extension, so arguments and repeated or mangled tails after it are not swallowed.
const PATH_RE = new RegExp(String.raw`[A-Za-z]:\\[^"<>|*?\r\n]*?\.(?:${EXEC_EXT})(?![A-Za-z0-9_.\\])`, "gi")
const HASH_RE = /(?<![A-Fa-f0-9])(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})(?![A-Fa-f0-9])/g
const IP_RE = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g
const URL_RE = /\bhttps?:\/\/[^\s"'<>)\]]+/gi
const REG_RE = /\b(?:HKLM|HKCU|HKU|HKCR|HKEY_[A-Z_]+):?\\[^\s"'\]]+/g

const uniq = (xs: string[]) => [...new Set(xs)]

export function extractEntities(text: string): Entities {
  const ips = (text.match(IP_RE) ?? []).filter((ip) => ip.split(".").every((o) => Number(o) <= 255))
  return {
    paths: uniq(text.match(PATH_RE) ?? []).slice(0, 8),
    hashes: uniq((text.match(HASH_RE) ?? []).map((h) => h.toLowerCase())).slice(0, 8),
    ips: uniq(ips).slice(0, 8),
    urls: uniq(text.match(URL_RE) ?? []).slice(0, 8),
    regKeys: uniq(text.match(REG_RE) ?? []).slice(0, 8),
  }
}

export const hasEntities = (e: Entities) => e.paths.length + e.hashes.length + e.ips.length + e.urls.length + e.regKeys.length > 0

/** Files Sentinel can sensibly run in the sandbox or analyse as a program. */
export const isProgramPath = (p: string) => /\.(exe|dll|scr|cpl|msi|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|jar|py)$/i.test(p)

/** `Name = value`, `Name -> target` or `Name: value`; null when the line has no such shape. */
export function splitLine(text: string): { name: string; sep: string; value: string } | null {
  const m = /^\s*(.{1,200}?)\s*(=|->|:)\s+(.*)$/.exec(text) ?? /^\s*([^=]{1,200}?)\s*(=|->)\s*(.*)$/.exec(text)
  return m && m[3] ? { name: m[1], sep: m[2], value: m[3] } : null
}
