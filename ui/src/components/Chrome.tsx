import type { ReactNode } from "react"
import {
  AuditIcon,
  Camera01Icon,
  CpuIcon,
  DashboardSquare01Icon,
  GlobalIcon,
  HeartCheckIcon,
  InvestigationIcon,
  PowerIcon,
  Radar01Icon,
  Settings02Icon,
  TestTube01Icon,
  UserShield01Icon,
  ViewOffSlashIcon,
  WorkHistoryIcon,
} from "@hugeicons/core-free-icons"
import type { IconSvgElement } from "@hugeicons/react"
import { Button } from "@/components/ui/button"
import { Separator } from "@/components/ui/separator"
import { Spinner } from "@/components/ui/spinner"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { Icon } from "@/components/common"
import { ago } from "@/lib/format"
import { cn } from "@/lib/utils"
import type { Live, ModuleSummary, View } from "@/lib/types"

function HStat({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-center gap-1.5 text-xs whitespace-nowrap text-muted-foreground">
      {label} <span className="font-medium text-foreground">{children}</span>
    </div>
  )
}

export function Header({
  live,
  connected,
  stopped,
  running,
  elevate,
  runAll,
  shutdown,
}: {
  live: Live | null
  connected: boolean
  stopped: boolean
  running: boolean
  elevate: () => void
  runAll: () => void
  shutdown: () => void
}) {
  const ok = connected && !live?.error
  const d = live?.defender || {}
  return (
    <header className="flex items-center gap-5 border-b bg-panel px-4">
      <div className="flex items-center gap-2.5 text-sm font-medium">
        <Tooltip>
          <TooltipTrigger asChild>
            <span role="img" aria-label={ok ? "Live feed connected" : "Live feed down"} className="relative flex size-2">
              {ok && <span className="absolute inline-flex size-full animate-ping rounded-full bg-ok opacity-50 [animation-duration:2s] motion-reduce:hidden" />}
              <span className={cn("relative inline-flex size-2 rounded-full", ok ? "bg-ok" : "bg-high")} />
            </span>
          </TooltipTrigger>
          <TooltipContent side="bottom" className="max-w-sm">
            {!connected ? "Sentinel server is not reachable" : live?.error ? `Live collector error: ${live.error}` : "Live feed connected"}
          </TooltipContent>
        </Tooltip>
        Sentinel
      </div>
      <Separator orientation="vertical" className="my-auto h-4 data-[orientation=vertical]:h-4" />
      <HStat label="Refreshed">
        <span className="tnum">{!connected ? <span className="text-high">disconnected</span> : live ? ago(live.ts) : "-"}</span>
      </HStat>
      <HStat label="Antivirus">
        {!live ? (
          "-"
        ) : d.present === false ? (
          <span className="text-high">Defender removed</span>
        ) : d.present ? (
          d.rtp ? (
            <span className="text-ok">Defender on</span>
          ) : (
            <span className="text-high">Defender off</span>
          )
        ) : (
          "-"
        )}
      </HStat>
      <HStat label="Privileges">
        {!live ? "-" : live.elevated ? <span className="text-ok">Administrator</span> : <span className="text-med">Standard user</span>}
      </HStat>
      {live?.sigPending ? (
        <HStat label="Verifying signatures">
          <span className="tnum flex items-center gap-1.5">
            <Spinner className="size-3 text-muted-foreground" />
            {live.sigPending}
          </span>
        </HStat>
      ) : null}
      <div className="flex-1" />
      {live && !live.elevated && !stopped && (
        <Button variant="outline" size="lg" onClick={elevate}>
          <Icon icon={UserShield01Icon} className="size-3.5" />
          Restart as admin
        </Button>
      )}
      <Button size="lg" disabled={running || stopped} onClick={runAll}>
        {running ? (
          <>
            <Spinner className="size-3.5" />
            Scanning…
          </>
        ) : (
          <>
            <Icon icon={Radar01Icon} className="size-3.5" />
            Run all checks
          </>
        )}
      </Button>
      <Tooltip>
        <TooltipTrigger asChild>
          <Button variant="destructive" size="lg" disabled={stopped} onClick={shutdown}>
            <Icon icon={PowerIcon} className="size-3.5" />
            {stopped ? "Stopped" : "Shut down"}
          </Button>
        </TooltipTrigger>
        <TooltipContent side="bottom">Stop all scans and helper processes, then close the server</TooltipContent>
      </Tooltip>
    </header>
  )
}

type Count = { v: string | number; tone?: "h" | "m" }

const NAV: { v: View; label: string; icon: IconSvgElement }[] = [
  { v: "overview", label: "Overview", icon: DashboardSquare01Icon },
  { v: "processes", label: "Processes", icon: CpuIcon },
  { v: "network", label: "Network", icon: GlobalIcon },
  { v: "capture", label: "Capture watch", icon: Camera01Icon },
  { v: "scans", label: "Scans", icon: Radar01Icon },
  { v: "exclusions", label: "Exclusions", icon: ViewOffSlashIcon },
  { v: "investigations", label: "Investigations", icon: InvestigationIcon },
  { v: "sandbox", label: "Sandbox lab", icon: TestTube01Icon },
  { v: "baselines", label: "Baselines & watchlists", icon: WorkHistoryIcon },
  { v: "health", label: "Health & storage", icon: HeartCheckIcon },
  { v: "audit", label: "Audit log", icon: AuditIcon },
  { v: "settings", label: "Settings", icon: Settings02Icon },
]

export function Nav({
  view,
  go,
  live,
  modules,
  exclusions,
}: {
  view: View
  go: (v: View) => void
  live: Live | null
  modules: ModuleSummary[]
  exclusions: number
}) {
  const counts: Partial<Record<View, Count>> = {}
  if (live) {
    const fp = live.procs.filter((p) => p.level >= 2).length
    const fc = live.conns.filter((c) => c.level >= 2).length
    const capNow = live.consent.filter((c) => c.inUse).length
    const sh = modules.reduce((a, m) => a + m.counts.high, 0)
    const sm = modules.reduce((a, m) => a + m.counts.med, 0)
    counts.processes = { v: fp || live.procs.length, tone: fp ? "m" : undefined }
    counts.network = { v: fc || live.conns.filter((c) => c.st === "Established").length, tone: fc ? "m" : undefined }
    counts.capture = { v: capNow ? `${capNow} live` : "", tone: capNow ? "h" : undefined }
    counts.scans = { v: sh || sm || "", tone: sh ? "h" : sm ? "m" : undefined }
  }
  counts.exclusions = { v: exclusions || "" }
  return (
    <nav aria-label="Sections" className="flex flex-col gap-0.5 border-r bg-panel px-2 py-2.5">
      {NAV.map(({ v, label, icon }) => (
        <div key={v} className="contents">
          {(v === "scans" || v === "investigations") && <Separator className="mx-1 my-2 w-auto" />}
          <button
            type="button"
            aria-current={view === v ? "page" : undefined}
            onClick={() => go(v)}
            className={cn(
              "flex items-center gap-2.5 rounded-md px-2.5 py-1.5 text-left text-[13px] text-muted-foreground hover:bg-muted/60 hover:text-foreground",
              view === v && "bg-muted text-foreground shadow-[inset_2px_0_0_var(--ring)]",
            )}
          >
            <Icon icon={icon} className="size-3.5" />
            <span className="flex-1">{label}</span>
            <span
              className={cn(
                "tnum font-mono text-[11px]",
                counts[v]?.tone === "h" ? "text-high" : counts[v]?.tone === "m" ? "text-med" : "text-muted-foreground",
              )}
            >
              {counts[v]?.v}
            </span>
          </button>
        </div>
      ))}
      <div className="mt-auto px-2.5 py-2 text-[11px] leading-relaxed text-muted-foreground">
        Local only: 127.0.0.1
        <br />
        Updates every 3 s
      </div>
    </nav>
  )
}
