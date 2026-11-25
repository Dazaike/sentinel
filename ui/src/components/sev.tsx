import { Badge } from "@/components/ui/badge"
import { cn } from "@/lib/utils"
import type { Sev } from "@/lib/types"

const SEV_CLASS: Record<Sev | "ok", string> = {
  high: "bg-high/15 text-high",
  med: "bg-med/15 text-med",
  low: "bg-low/15 text-low",
  info: "bg-muted text-muted-foreground",
  ok: "bg-ok/12 text-ok",
}

export function SevBadge({ sev, label, className }: { sev: Sev | "ok"; label?: string; className?: string }) {
  return (
    <Badge className={cn("h-4.5 w-11 shrink-0 rounded-sm px-0 font-mono text-[10px] tracking-wide uppercase", SEV_CLASS[sev], className)}>
      {label ?? sev}
    </Badge>
  )
}

const DOT_CLASS = ["border-muted-foreground/60", "border-low bg-low", "border-med bg-med", "border-high bg-high"]

export function LevelDot({ level, className }: { level: number; className?: string }) {
  return (
    <span
      aria-label={level < 0 ? "No flags" : `Severity ${["info", "low", "medium", "high"][level]}`}
      className={cn("inline-block size-2 shrink-0 rounded-full border align-middle", level < 0 ? "border-border" : DOT_CLASS[level], className)}
    />
  )
}

export function SevCounts({ high, med, low, className }: { high: number; med: number; low?: number; className?: string }) {
  return (
    <span className={cn("tnum flex gap-2.5 font-mono text-xs", className)}>
      <span className={high ? "text-high" : "text-muted-foreground"}>{high} high</span>
      <span className={med ? "text-med" : "text-muted-foreground"}>{med} med</span>
      {low !== undefined && <span className={low ? "text-low" : "text-muted-foreground"}>{low} low</span>}
    </span>
  )
}
