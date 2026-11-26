/** Maps live/scan items to `POST /investigations` targets (foundation §6 target shapes and limits). */
import type { Conn, Proc } from "@/lib/types"
import type { InvestigationTarget } from "@/lib/v1/types"

export type TargetResult = { target: InvestigationTarget } | { unavailable: string }

export function procTarget(p: Pick<Proc, "pid" | "start">): TargetResult {
  if (!Number.isInteger(p.pid) || p.pid < 0) return { unavailable: "This process has no valid PID." }
  // The creation time pins the exact process instance; without it the server matches by PID only.
  return { target: p.start ? { type: "process", pid: p.pid, start: p.start.slice(0, 64) } : { type: "process", pid: p.pid } }
}

const PORT = (n: number) => Number.isInteger(n) && n >= 0 && n <= 65535

export function connTarget(c: Pick<Conn, "pid" | "proto" | "la" | "lp" | "ra" | "rp">): TargetResult {
  if (!Number.isInteger(c.pid) || c.pid < 0) return { unavailable: "This connection has no valid owning PID." }
  const t: InvestigationTarget = { type: "connection", pid: c.pid }
  const proto = c.proto?.toLowerCase()
  if (proto === "tcp" || proto === "udp") t.proto = proto
  if (c.la && c.la.length <= 64) t.la = c.la
  if (PORT(c.lp)) t.lp = c.lp
  if (c.ra && c.ra.length <= 64) t.ra = c.ra
  if (PORT(c.rp)) t.rp = c.rp
  return { target: t }
}

export function findingTarget(module: string, key: string): TargetResult {
  if (!/^[a-z0-9_]{1,40}$/.test(module)) return { unavailable: "This scan module cannot be investigated." }
  if (!key) return { unavailable: "This finding has no text to identify it." }
  if (key.length > 1000) return { unavailable: "This finding's text is longer than investigations accept (1000 characters)." }
  return { target: { type: "finding", module, key } }
}
