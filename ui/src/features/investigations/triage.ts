/** Labels and the click actions behind search hits and folder file rows (no React). */
import {
  ComputerIcon,
  File01Icon,
  FolderOpenIcon,
  Search01Icon,
  SecurityCheckIcon,
  Wifi01Icon,
} from "@hugeicons/core-free-icons"
import type { IconSvgElement } from "@hugeicons/react"
import { createInvestigation, getArtifact, registerArtifact, startFolder, startStatic } from "@/lib/v1/api"
import type { Artifact, FileBand, HitSource, HitTarget, Investigation, InvestigationTarget, TARGET_TYPES } from "@/lib/v1/types"
import { asRecord } from "./evidence"

export type TargetType = (typeof TARGET_TYPES)[number]

/** The question a search investigation was started with (from its stored snapshot; the label is only a shortened copy). */
export function searchQuestion(inv: Pick<Investigation, "snapshot" | "target">): string {
  const q = asRecord(asRecord(inv.snapshot?.data)?.record)?.query
  return typeof q === "string" ? q : inv.target.label.replace(/^Search: /, "")
}

export const TARGET_LABEL: Record<TargetType, string> = {
  process: "Process",
  connection: "Connection",
  finding: "Scan finding",
  artifact: "File",
  search: "Question",
  folder: "Folder",
}

export const TARGET_ICON: Record<TargetType, IconSvgElement> = {
  process: ComputerIcon,
  connection: Wifi01Icon,
  finding: SecurityCheckIcon,
  artifact: File01Icon,
  search: Search01Icon,
  folder: FolderOpenIcon,
}

export const TARGET_HELP: Record<TargetType, string> = {
  process: "A program that was running when you asked.",
  connection: "A network connection a program had open.",
  finding: "A line or row from one of Sentinel's scans.",
  artifact: "A file Sentinel has fingerprinted (its SHA-256) so it can be analysed.",
  search: "A question you typed, answered by looking through the data Sentinel has.",
  folder: "A folder whose files were listed, fingerprinted and ranked for review.",
}

export const SOURCE_INFO: Record<HitSource, { title: string; hint: string; icon: IconSvgElement }> = {
  process: { title: "Running programs", hint: "Matched a program's name, location, command line or window title.", icon: ComputerIcon },
  connection: { title: "Network connections", hint: "Matched where a connection goes (address, host name or port) or the program that owns it.", icon: Wifi01Icon },
  scan_module: { title: "Saved scan results", hint: "Matched a line or table row in the output of a scan you ran earlier (startup items, scheduled tasks, signatures…).", icon: SecurityCheckIcon },
  artifact: { title: "Files Sentinel already knows", hint: "Matched a file you registered or dropped earlier (by name, location or SHA-256).", icon: File01Icon },
  file: { title: "Files and folders by name", hint: "Matched a file or folder name. Only names are checked here; nothing is opened or run.", icon: FolderOpenIcon },
}

export const BAND_LABEL: Record<FileBand, string> = { high: "Look first", medium: "Worth a look", low: "Minor", none: "Nothing stood out" }
export const BAND_TONE: Record<FileBand, "high" | "med" | "info" | undefined> = { high: "high", medium: "med", low: "info", none: undefined }

export const FILE_KIND_LABEL: Record<string, string> = { pe: "Windows program", script: "Script", archive: "Archive", elf: "Linux program", other: "Other" }

export const FILE_STATUS_LABEL: Record<string, string> = {
  listed: "Listed only",
  hashed: "Fingerprinted",
  analyzed: "Analysed",
  analysis_failed: "Analysis failed",
  register_failed: "Could not fingerprint",
  skipped_large: "Too large, listed only",
  unreadable: "Could not be read",
}

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`
  const units = ["KB", "MB", "GB"]
  let v = n / 1024
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v >= 100 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`
}

/** What something can be asked to do: a hit or a folder row, reduced to the references the actions need. */
export interface FileRef {
  artifact_id?: string | null
  file_path?: string | null
}

export interface HitLike extends FileRef {
  target: HitTarget | null
}

export interface HitActions {
  investigate: boolean
  analyze: boolean
  sandbox: boolean
}

/** The local file a hit or row stands for, when there is one. */
export function filePathOf(h: HitLike | FileRef): string | null {
  const t = "target" in h ? h.target : null
  return t?.type === "file" ? t.path : (h.file_path ?? null)
}

export function hitActions(h: HitLike): HitActions {
  const file = !!(h.artifact_id || filePathOf(h) || h.target?.type === "artifact")
  return { investigate: h.target !== null, analyze: file, sandbox: file }
}

/** A hit's typed target as a `POST /investigations` target, or null when it needs a step first (a file or a folder). */
export function directTarget(t: HitTarget | null): InvestigationTarget | null {
  if (!t || t.type === "file" || t.type === "folder") return null
  return t
}

/** The registered artifact for a file reference (registering the file by path when needed). Hashes the file; never runs it. */
export async function ensureArtifact(ref: FileRef & { target?: HitTarget | null }): Promise<Artifact> {
  const id = ref.artifact_id ?? (ref.target?.type === "artifact" ? ref.target.artifact_id : null)
  if (id) return getArtifact(id)
  const path = filePathOf({ target: ref.target ?? null, ...ref })
  if (!path) throw new Error("This item has no file on disk to analyse.")
  return registerArtifact(path)
}

/** Creates the investigation a hit stands for and returns its id. */
export async function investigateHit(h: HitLike): Promise<string> {
  const direct = directTarget(h.target)
  if (direct) return (await createInvestigation(direct)).id
  if (h.target?.type === "folder") return (await startFolder({ path: h.target.path })).investigation.id
  const art = await ensureArtifact(h)
  return (await createInvestigation({ type: "artifact", artifact_id: art.id })).id
}

/**
 * "Analyze file": registers the file, opens an artifact investigation for it and starts basic static analysis
 * (reads the bytes only; nothing runs). Returns both ids so the caller can open the investigation.
 */
export async function analyzeFile(ref: FileRef & { target?: HitTarget | null }): Promise<{ investigationId: string; artifactId: string }> {
  const art = await ensureArtifact(ref)
  const inv = await createInvestigation({ type: "artifact", artifact_id: art.id })
  await startStatic({ artifact_id: art.id, level: "basic", investigation_id: inv.id })
  return { investigationId: inv.id, artifactId: art.id }
}
