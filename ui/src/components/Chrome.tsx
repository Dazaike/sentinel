import type { ReactNode } from "react"
import {
  Add01Icon,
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
  Wifi01Icon,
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

/** One labelled fact in the header; hovering explains what it means and why it matters. */
function HStat({ label, tip, tone, children }: { label: string; tip: ReactNode; tone?: "ok" | "warn" | "bad"; children: ReactNode }) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <div className="flex cursor-default flex-col justify-center leading-tight whitespace-nowrap">
          <span className="text-[10px] tracking-wide text-muted-foreground uppercase">{label}</span>
          <span className={cn("text-xs font-medium", tone === "ok" && "text-ok", tone === "warn" && "text-med", tone === "bad" && "text-high")}>{children}</span>
        </div>
      </TooltipTrigger>
      <TooltipContent side="bottom" className="max-w-xs">
        {tip}
      </TooltipContent>
    </Tooltip>
  )
}

export function Header({
  live,
  modules,
  connected,
  stopped,
  running,
  elevate,
  runAll,
  shutdown,
  newInvestigation,
  openOverview,
}: {
  live: Live | null
  modules: ModuleSummary[]
  connected: boolean
  stopped: boolean
  running: boolean
  elevate: () => void
  runAll: () => void
  shutdown: () => void
  newInvestigation: () => void
  openOverview: () => void
}) {
  const ok = connected && !live?.error
  const d = live?.defender || {}
  const high = modules.reduce((a, m) => a + m.counts.high, 0)
  const med = modules.reduce((a, m) => a + m.counts.med, 0)
  const ran = modules.filter((m) => m.status === "done").length
  const flaggedProcs = live ? live.procs.filter((p) => p.level >= 3).length : 0
  const status =
    high + flaggedProcs > 0
      ? { tone: "bad" as const, text: `${high + flaggedProcs} high-risk to review`, tip: "High-severity findings from the scans or running programs. Open the Overview to review them." }
      : med > 0
        ? { tone: "warn" as const, text: `${med} to look at`, tip: "Medium findings: unusual, but not clearly dangerous. Open the Overview to review them." }
        : ran === 0
          ? { tone: undefined, text: "No scans run yet", tip: "Run all checks to inspect startup entries, scheduled tasks, network settings and unsigned programs." }
          : { tone: "ok" as const, text: "Nothing flagged", tip: `${ran} of ${modules.length} scans have run and found nothing high or medium. That is not proof the PC is clean.` }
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
      <Separator orientation="vertical" className="my-auto h-6 data-[orientation=vertical]:h-6" />
      <button type="button" onClick={openOverview} className="rounded-md px-1.5 text-left transition-colors hover:bg-muted/60">
        <HStat label="Status" tone={status.tone} tip={status.tip}>
          {status.text}
        </HStat>
      </button>
      <HStat
        label="Live monitor"
        tone={!connected ? "bad" : live?.error ? "warn" : "ok"}
        tip="Sentinel reads running programs and network connections every 3 seconds. Everything stays on this PC."
      >
        <span className="tnum">{!connected ? "Disconnected" : live ? `Watching · ${ago(live.ts)}` : "Starting…"}</span>
      </HStat>
      <HStat
        label="Antivirus"
        tone={!live ? undefined : d.present === false ? "bad" : d.present ? (d.rtp ? "ok" : "bad") : undefined}
        tip="Windows Defender's state. Sentinel is a second opinion and does not replace an antivirus."
      >
        {!live ? "-" : d.present === false ? "None running" : d.present ? (d.rtp ? "Defender protecting" : "Defender off") : "Unknown"}
      </HStat>
      <HStat
        label="Access"
        tone={!live ? undefined : live.elevated ? "ok" : "warn"}
        tip={live?.elevated ? "Running as administrator: every scan can see system processes." : "Running as a standard user: autoruns, memory scans and the Safety Scanner are limited. Use Restart as admin."}
      >
        {!live ? "-" : live.elevated ? "Administrator" : "Standard user"}
      </HStat>
      {live?.sigPending ? (
        <HStat label="Verifying signatures" tip="Sentinel is checking which running programs are digitally signed. Flags may change when this finishes.">
          <span className="tnum flex items-center gap-1.5">
            <Spinner className="size-3 text-muted-foreground" />
            {live.sigPending} left
          </span>
        </HStat>
      ) : null}
      <div className="flex-1" />
      <Button size="lg" variant="outline" disabled={stopped} onClick={newInvestigation}>
        <Icon icon={Add01Icon} className="size-3.5" />
        New investigation
      </Button>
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

interface NavItem {
  v: View
  label: string
  icon: IconSvgElement
  /** Plain-language description shown on hover. */
  about: string
}

const NAV_GROUPS: { title: string; items: NavItem[] }[] = [
  {
    title: "This PC, live",
    items: [
      { v: "overview", label: "Overview", icon: DashboardSquare01Icon, about: "Start here: what needs attention and quick ways to investigate." },
      { v: "processes", label: "Processes", icon: CpuIcon, about: "Every program running right now, with signature and risk flags." },
      { v: "network", label: "Network", icon: GlobalIcon, about: "Every open connection and listening port, and which program owns it." },
      { v: "capture", label: "Capture watch", icon: Camera01Icon, about: "Which apps use the camera, microphone or screen capture." },
    ],
  },
  {
    title: "Scans",
    items: [
      { v: "scans", label: "Scans", icon: Radar01Icon, about: "Deeper checks of startup entries, tasks, network settings and unsigned programs." },
      { v: "lan", label: "Home network", icon: Wifi01Icon, about: "Every device on your Wi-Fi or LAN, and which could have a camera or microphone." },
      { v: "exclusions", label: "Exclusions", icon: ViewOffSlashIcon, about: "Things you marked as known-safe so they stop being flagged." },
    ],
  },
  {
    title: "Investigate",
    items: [
      { v: "investigations", label: "Investigations", icon: InvestigationIcon, about: "Dig into a program, file, folder or question with evidence and an AI second opinion." },
      { v: "sandbox", label: "Sandbox lab", icon: TestTube01Icon, about: "Run a suspicious file in an isolated box with the network off and watch what it does." },
    ],
  },
  {
    title: "Maintain",
    items: [
      { v: "baselines", label: "Baselines & watchlists", icon: WorkHistoryIcon, about: "Remember what is normal on this PC and get told when something new appears." },
      { v: "health", label: "Health & storage", icon: HeartCheckIcon, about: "Is each detector working, and how much space Sentinel's data uses." },
      { v: "audit", label: "Audit log", icon: AuditIcon, about: "A record of everything Sentinel did or sent on your behalf." },
      { v: "settings", label: "Settings", icon: Settings02Icon, about: "AI providers, internet access, lookup keys and analysis tools." },
    ],
  },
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
    <nav aria-label="Sections" className="flex flex-col gap-0.5 overflow-auto border-r bg-panel px-2 py-2.5">
      {NAV_GROUPS.map((g, gi) => (
        <div key={g.title} className={cn("flex flex-col gap-0.5", gi > 0 && "mt-3")}>
          <div className="px-2.5 pb-1 text-[10px] tracking-wide text-muted-foreground/80 uppercase">{g.title}</div>
          {g.items.map(({ v, label, icon, about }) => (
            <Tooltip key={v}>
              <TooltipTrigger asChild>
                <button
                  type="button"
                  aria-current={view === v ? "page" : undefined}
                  onClick={() => go(v)}
                  className={cn(
                    "relative flex items-center gap-2.5 rounded-md px-2.5 py-1.5 text-left text-[13px] text-muted-foreground transition-colors hover:bg-muted/60 hover:text-foreground",
                    "before:absolute before:inset-y-1.5 before:left-0 before:w-0.5 before:origin-center before:scale-y-0 before:rounded-full before:bg-ring before:transition-transform motion-reduce:before:transition-none",
                    view === v && "bg-muted text-foreground before:scale-y-100",
                  )}
                >
                  <Icon icon={icon} className="size-3.5" />
                  <span className="flex-1">{label}</span>
                  <span className={cn("tnum font-mono text-[11px]", counts[v]?.tone === "h" ? "text-high" : counts[v]?.tone === "m" ? "text-med" : "text-muted-foreground")}>
                    {counts[v]?.v}
                  </span>
                </button>
              </TooltipTrigger>
              <TooltipContent side="right" className="max-w-56">
                {about}
              </TooltipContent>
            </Tooltip>
          ))}
        </div>
      ))}
      <div className="mt-auto px-2.5 py-2 text-[11px] leading-relaxed text-muted-foreground">
        Everything stays on this PC
        <br />
        Live data updates every 3 s
      </div>
    </nav>
  )
}
