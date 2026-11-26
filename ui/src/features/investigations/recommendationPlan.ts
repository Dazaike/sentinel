/**
 * What a recommendation button does, decided from the investigation's own evidence (no React, no network).
 * Every action is started by a click, uses an existing gated endpoint, and none of them deletes or changes anything on the PC.
 */
import type { Evidence, Investigation, WATCH_KINDS } from "@/lib/v1/types"
import { artifactHints, asRecord, scalarText } from "./evidence"
import type { FileRef } from "./triage"

export type WatchKind = (typeof WATCH_KINDS)[number]

export interface Subject {
  name: string | null
  path: string | null
  sha256: string | null
  ip: string | null
  host: string | null
  port: number | null
  cmd: string | null
  registry: string[]
  services: string[]
  tasks: string[]
  artifactId: string | null
}

const REG = /\bHK(?:EY_[A-Z_]+|LM|CU|CR|U|CC)\\[^\r\n"|<>]+/g
const IMAGE = /[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n]+?\.(?:exe|dll|sys|scr|bat|cmd|ps1|vbs|js|lnk|msi)\b/gi
const SHA256 = /^[a-f0-9]{64}$/i
const AUTORUNS_COLS = 8

const uniq = <T,>(xs: T[]) => [...new Set(xs)]
const clip = (s: string, n = 300) => s.slice(0, n)

export function emptySubject(): Subject {
  return { name: null, path: null, sha256: null, ip: null, host: null, port: null, cmd: null, registry: [], services: [], tasks: [], artifactId: null }
}

function scanText(s: string, out: Subject) {
  for (const m of s.match(REG) ?? []) out.registry.push(clip(m.trim().replace(/[\s.,;]+$/, ""), 400))
  const img = s.match(IMAGE)?.[0]
  if (img && !out.path) out.path = clip(img, 400)
}

/** The things an investigation is about, read from its evidence (never from model output). */
export function subjectOf(inv: Pick<Investigation, "target">, evidence: Evidence[]): Subject {
  const s = emptySubject()
  const cur = evidence.filter((e) => !e.superseded_by)
  for (const e of cur) {
    const d = asRecord(e.data)
    const rec = asRecord(d?.record)
    if (!d || !rec) continue
    if (e.kind === "observation.process") {
      s.name ??= scalarText(rec.name)
      s.path ??= scalarText(rec.path)
      s.cmd ??= scalarText(rec.cmd)
    } else if (e.kind === "observation.connection") {
      s.ip ??= scalarText(rec.ra)
      s.host ??= scalarText(rec.host) || null
      const rp = Number(rec.rp)
      if (Number.isInteger(rp)) s.port ??= rp
      s.name ??= scalarText(rec.name)
    } else if (e.kind === "observation.artifact") {
      s.path ??= scalarText(rec.path)
      s.name ??= scalarText(rec.display_name)
      const h = scalarText(rec.sha256)
      if (h && SHA256.test(h)) s.sha256 ??= h.toLowerCase()
      s.artifactId ??= scalarText(rec.id)
    } else if (e.kind === "observation.finding") {
      const key = scalarText(rec.key)
      if (key) scanText(key, s)
      const mod = scalarText(asRecord(rec.module)?.id)
      for (const row of Array.isArray(rec.rows) ? rec.rows : []) {
        const cells = asRecord(row)?.cells
        if (!Array.isArray(cells)) continue
        const c = cells.map((x) => (typeof x === "string" ? x : ""))
        for (const cell of c) scanText(cell, s)
        if (mod === "autoruns" && c.length === AUTORUNS_COLS) {
          const [entry, category, location, , , image, , sha] = c
          if (image && !s.path) s.path = clip(image, 400)
          if (sha && SHA256.test(sha)) s.sha256 ??= sha.toLowerCase()
          if (entry) {
            s.name ??= clip(entry, 120)
            if (/service/i.test(category)) s.services.push(clip(entry, 120))
            else if (/task/i.test(category)) s.tasks.push(clip(entry, 120))
            else if (/^HK/i.test(location) && !s.registry.some((r) => r.startsWith(location))) s.registry.push(`${clip(location, 300)}  (entry: ${clip(entry, 120)})`)
          }
        }
      }
      for (const f of Array.isArray(rec.flags) ? rec.flags : []) {
        const t = scalarText(asRecord(f)?.text)
        if (t) scanText(t, s)
      }
    } else if (e.kind.startsWith("static.")) {
      const h = scalarText(d.sha256)
      if (h && SHA256.test(h)) s.sha256 ??= h.toLowerCase()
    }
  }
  const hints = artifactHints(cur)
  if (inv.target.type === "artifact") s.artifactId ??= inv.target.id
  s.artifactId ??= hints.artifactIds[0] ?? null
  s.path ??= hints.paths[0] ?? null
  s.registry = uniq(s.registry).slice(0, 6)
  s.services = uniq(s.services).slice(0, 4)
  s.tasks = uniq(s.tasks).slice(0, 4)
  return s
}

export function fileRefOf(s: Subject): FileRef | null {
  return s.artifactId || s.path ? { artifact_id: s.artifactId, file_path: s.path } : null
}

// ---------------------------------------------------------------- watch this

/** The best single thing to watch for: a hash identifies a file exactly, then a path, then an address, then a name. */
export function watchTarget(inv: Pick<Investigation, "target">, s: Subject): { kind: WatchKind; value: string; name: string } | null {
  const pick = (kind: WatchKind, value: string | null) => (value ? { kind, value: value.slice(0, 500), name: `Watch ${kind}: ${value.slice(0, 80)}` } : null)
  if (inv.target.type === "connection") return pick("ip", s.ip) ?? pick("host", s.host) ?? (s.port !== null ? pick("port", String(s.port)) : null)
  return pick("sha256", s.sha256) ?? pick("path", s.path) ?? pick("name", s.name) ?? pick("ip", s.ip)
}

// ---------------------------------------------------------------- dig deeper / collect more

export const TAB_LABEL: Record<string, string> = {
  overview: "Overview",
  evidence: "Evidence",
  research: "Research",
  static: "Static & deep",
}

export type DigPlan = { action: "artifact"; ref: FileRef } | { action: "tab"; tab: string; text: string }

export function digDeeperPlan(inv: Pick<Investigation, "target">, s: Subject): DigPlan {
  const t = inv.target.type
  if (t === "artifact") return { action: "tab", tab: "static", text: "Opened Static & deep: run the deeper analysis levels from there." }
  const ref = fileRefOf(s)
  if (ref && (t === "process" || t === "connection" || t === "finding")) return { action: "artifact", ref }
  if (t === "search" || t === "folder") return { action: "tab", tab: "evidence", text: "Opened Evidence: every item Sentinel collected, with its source." }
  return { action: "tab", tab: "research", text: "Opened Research: look the indicators up in the sources you have enabled." }
}

export type CollectPlan = { action: "static"; ref: FileRef } | { action: "tab"; tab: string; text: string } | { action: "none"; text: string }

export function collectMorePlan(s: Subject, evidence: Evidence[]): CollectPlan {
  const cur = evidence.filter((e) => !e.superseded_by)
  const hasStatic = cur.some((e) => e.kind.startsWith("static."))
  const hasIntel = cur.some((e) => e.kind.startsWith("intel."))
  const ref = fileRefOf(s)
  if (!hasStatic && ref) return { action: "static", ref }
  if (!hasIntel) return { action: "tab", tab: "research", text: "No outside reputation data yet. Opened Research, where you choose the sources and approve anything that would be sent." }
  if (!hasStatic) return { action: "none", text: "There is no file on disk to analyse for this item, and reputation data is already attached." }
  return { action: "tab", tab: "static", text: "Static analysis and reputation data are already attached. Opened Static & deep for the deeper levels." }
}

// ---------------------------------------------------------------- how to remove (instructions only)

export interface RemovalStep {
  title: string
  body: string
  /** Something to paste into PowerShell yourself. Sentinel never runs it. */
  copy?: string
}

export interface RemovalPlan {
  found: { label: string; value: string }[]
  steps: RemovalStep[]
}

const ps = (s: string) => s.replace(/'/g, "''")

export function removalPlan(s: Subject): RemovalPlan {
  const found: RemovalPlan["found"] = []
  const steps: RemovalStep[] = []
  if (s.path) found.push({ label: "File", value: s.path })
  for (const r of s.registry) found.push({ label: "Registry", value: r })
  for (const v of s.services) found.push({ label: "Service", value: v })
  for (const v of s.tasks) found.push({ label: "Scheduled task", value: v })
  if (s.sha256) found.push({ label: "SHA-256", value: s.sha256 })
  if (s.path) {
    steps.push({
      title: "Look at the file first",
      body: "Check who made it and when. A valid publisher you recognise usually means you should keep it.",
      copy: `Get-AuthenticodeSignature -LiteralPath '${ps(s.path)}' | Format-List Status, SignerCertificate`,
    })
    steps.push({
      title: "Close it if it is running",
      body: "Task Manager → Details → right-click the program → End task. Closing a program changes nothing on disk.",
    })
    steps.push({
      title: "Move it aside rather than deleting it",
      body: "In File Explorer, cut the file and paste it into a new folder such as C:\\Quarantine. Nothing is lost, and you can put it back if something stops working. Delete it for good only when you are sure.",
      copy: `New-Item -ItemType Directory -Force -Path 'C:\\Quarantine' | Out-Null; Move-Item -LiteralPath '${ps(s.path)}' -Destination 'C:\\Quarantine\\'`,
    })
  }
  for (const r of s.registry) {
    const key = r.replace(/\s+\(entry:.*\)$/, "")
    steps.push({
      title: "Registry entry",
      body: `Press Win+R, run regedit, and go to the key. Right-click it → Export first to save a backup, then remove only the value this finding names. ${r}`,
      copy: `Get-ItemProperty -Path 'Registry::${ps(key)}'`,
    })
  }
  for (const v of s.services) {
    steps.push({
      title: `Service "${v}"`,
      body: "Open Services (services.msc), find it, set Startup type to Disabled and Stop it. That is reversible; deleting a service is not.",
      copy: `Get-Service -Name '${ps(v)}' | Format-List *`,
    })
  }
  for (const v of s.tasks) {
    steps.push({
      title: `Scheduled task "${v}"`,
      body: "Open Task Scheduler, find the task and choose Disable first. Delete it only after you have seen nothing break.",
      copy: `Get-ScheduledTask -TaskName '${ps(v)}' | Format-List *`,
    })
  }
  return { found, steps }
}

export const REMOVAL_STATEMENT = "Sentinel will not delete, move, disable or change anything. These are instructions for you to follow yourself."
