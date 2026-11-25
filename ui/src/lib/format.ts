import type { Conn, Sev, SortState } from "./types"

export const SEVN: Record<Sev, number> = { high: 3, med: 2, low: 1, info: 0 }

export const mb = (b: number) => (b ? (b / 1048576).toFixed(0) + " MB" : "-")

export const ago = (t: number) => {
  if (!t) return "-"
  const s = Math.round(Date.now() / 1000 - t)
  return s < 2 ? "now" : s + " s ago"
}

// Always include the year: capture history and scan results span several years.
export const fmtTime = (iso: string | null | undefined) =>
  iso ? new Date(iso).toLocaleString([], { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "-"

export const capLabel = (c: string) =>
  ({
    graphicsCaptureProgrammatic: "screen capture",
    graphicsCaptureWithoutBorder: "borderless screen capture",
    webcam: "the camera",
    microphone: "the microphone",
  })[c] ?? c

export const appName = (a: string) => (a.includes("\\") ? a.split("\\").pop()! : a.replace(/_[a-z0-9]{13}$/, ""))

export const connKey = (c: Conn) => `${c.proto}|${c.pid}|${c.la}|${c.lp}|${c.ra}|${c.rp}`

export const isLoopback = (addr: string) => /^(127\.|::1)/.test(addr)

export function sortRows<T extends { level: number }>(rows: T[], [k, dir]: SortState): T[] {
  return rows.sort((a, b) => {
    const x = (a as Record<string, unknown>)[k] ?? ""
    const y = (b as Record<string, unknown>)[k] ?? ""
    return ((x as number) > (y as number) ? 1 : (x as number) < (y as number) ? -1 : 0) * dir || b.level - a.level
  })
}

export function nextSort([k, dir]: SortState, col: string): SortState {
  return [col, k === col ? (dir === 1 ? -1 : 1) : col === "name" ? 1 : -1]
}
