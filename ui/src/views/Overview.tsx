import type { ReactNode } from "react"
import { Alert02Icon, UserShield01Icon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Icon, PageTitle, SectionTitle } from "@/components/common"
import { ExcludeIconButton, useExclusions } from "@/components/exclusions"
import { LevelDot, SevBadge } from "@/components/sev"
import { appName, capLabel, connKey, fmtTime, isLoopback, SEVN } from "@/lib/format"
import { cn } from "@/lib/utils"
import type { Live, ModuleSummary, Sev, View } from "@/lib/types"

export interface ReviewItem {
  sev: Sev
  what: string
  src: string
  go: () => void
  /** Module findings can be excluded; live items are excluded from the Inspector. */
  finding?: { module: string; text: string; why: string }
}

export function needsReview(
  live: Live,
  modules: ModuleSummary[],
  select: (type: "proc" | "conn", id: number | string, toView: View) => void,
  openModule: (id: string, line?: number) => void,
): ReviewItem[] {
  const items: ReviewItem[] = []
  for (const p of live.procs)
    for (const [s, why] of p.flags)
      if (SEVN[s] >= 2) items.push({ sev: s, what: `${p.name} (${p.pid}): ${why}`, src: "Process", go: () => select("proc", p.pid, "processes") })
  for (const c of live.conns)
    for (const [s, why] of c.flags)
      if (SEVN[s] >= 2) items.push({ sev: s, what: `${c.name} → ${c.ra}:${c.rp}: ${why}`, src: "Network", go: () => select("conn", connKey(c), "network") })
  for (const m of modules)
    for (const f of m.top)
      items.push({ sev: f.sev, what: `${f.why}: ${f.text}`, src: m.name, go: () => openModule(m.id, f.line), finding: { module: m.id, text: f.text, why: f.why } })
  return items.sort((a, b) => SEVN[b.sev] - SEVN[a.sev])
}

type Tone = "" | "h" | "m" | "ok"
const TONE: Record<Tone, string> = { "": "text-foreground", h: "text-high", m: "text-med", ok: "text-ok" }

function Stat({ n, label, tone, onClick }: { n: number; label: string; tone: Tone; onClick: () => void }) {
  return (
    <button type="button" onClick={onClick} className="flex flex-col items-start gap-1 border-r px-4 py-3.5 text-left last:border-r-0 hover:bg-muted/50">
      <span className={cn("tnum font-mono text-2xl leading-none font-medium", TONE[tone])}>{n}</span>
      <span className="text-xs text-muted-foreground">{label}</span>
    </button>
  )
}

function Banner({ tone, children, action, onAction, icon }: { tone: "bad" | "warn"; children: ReactNode; action: string; onAction: () => void; icon: typeof Alert02Icon }) {
  return (
    <div
      role="status"
      className={cn(
        "mb-3 flex items-center gap-3 rounded-lg border px-3.5 py-2.5 text-[13px]",
        tone === "bad" ? "border-high/40 bg-high/6" : "border-med/35 bg-med/6",
      )}
    >
      <Icon icon={icon} className={tone === "bad" ? "text-high" : "text-med"} />
      <div className="flex-1">{children}</div>
      <Button variant="outline" onClick={onAction}>
        {action}
      </Button>
    </div>
  )
}

export function OverviewView({
  live,
  modules,
  items,
  go,
  elevate,
}: {
  live: Live
  modules: ModuleSummary[]
  items: ReviewItem[]
  go: (v: View) => void
  elevate: () => void
}) {
  const { exclude } = useExclusions()
  const capNow = live.consent.filter((c) => c.inUse)
  const ext = live.conns.filter((c) => c.st === "Established" && c.public).length
  const listen = live.conns.filter((c) => c.st === "Listen" && !isLoopback(c.la)).length
  const sh = modules.reduce((a, m) => a + m.counts.high, 0)
  const sm = modules.reduce((a, m) => a + m.counts.med, 0)
  const ran = modules.filter((m) => m.status === "done").length
  const flagged = live.procs.filter((p) => p.level >= 2).length
  const d = live.defender || {}

  return (
    <div className="h-full overflow-auto px-6 pt-5 pb-10">
      <PageTitle title="Overview">Live state of this PC plus findings from completed scans. Click anything to inspect it.</PageTitle>

      {d.present === false && (
        <Banner tone="bad" icon={Alert02Icon} action="Open scans" onAction={() => go("scans")}>
          <span className="font-medium">No antivirus is running.</span> Microsoft Defender's service was removed from this PC and no other antivirus is
          registered. Use the Microsoft Safety Scanner modules under Scans for a malware engine pass.
        </Banner>
      )}
      {!live.elevated && (
        <Banner tone="warn" icon={UserShield01Icon} action="Restart as admin" onAction={elevate}>
          Running as a standard user. Autoruns, memory scanning, and the Safety Scanner need administrator rights to see system processes.
        </Banner>
      )}

      <div className="mt-1 grid grid-cols-3 overflow-hidden rounded-lg border bg-panel xl:grid-cols-6 max-xl:[&>button:nth-child(-n+3)]:border-b max-xl:[&>button:nth-child(3)]:border-r-0">
        <Stat n={live.procs.length} label="Processes" tone="" onClick={() => go("processes")} />
        <Stat
          n={flagged}
          label="Flagged processes"
          tone={live.procs.some((p) => p.level >= 3) ? "h" : flagged ? "m" : "ok"}
          onClick={() => go("processes")}
        />
        <Stat n={ext} label="Internet connections" tone="" onClick={() => go("network")} />
        <Stat n={listen} label="Open listening ports" tone={listen ? "m" : "ok"} onClick={() => go("network")} />
        <Stat n={capNow.length} label="Capturing now" tone={capNow.length ? "h" : "ok"} onClick={() => go("capture")} />
        <Stat n={sh + sm} label={`Scan findings (${ran}/${modules.length} run)`} tone={sh ? "h" : sm ? "m" : "ok"} onClick={() => go("scans")} />
      </div>

      <SectionTitle>Capture right now</SectionTitle>
      {capNow.length ? (
        <div className="flex flex-col gap-2">
          {capNow.map((c) => (
            <div key={c.cap + c.app} className="flex items-center gap-2.5 rounded-lg border border-high/45 bg-high/6 px-3.5 py-2.5">
              <SevBadge sev="high" />
              <span className="font-medium">{appName(c.app)}</span>
              <span className="text-muted-foreground">
                is using {capLabel(c.cap)} since {fmtTime(c.start)}
              </span>
            </div>
          ))}
        </div>
      ) : (
        <div className="flex items-center gap-2.5 rounded-lg border px-3.5 py-2.5 text-muted-foreground">
          <LevelDot level={0} />
          Nothing is using the camera, microphone, or the Windows screen-capture API.
        </div>
      )}

      <SectionTitle>
        Needs review <span className="tnum font-mono text-xs font-normal text-muted-foreground">{items.length}</span>
      </SectionTitle>
      <div className="border-t">
        {items.length ? (
          items.slice(0, 120).map((it, i) => (
            <div key={i} className="grid grid-cols-[minmax(0,1fr)_32px] items-center border-b hover:bg-muted/50">
              <button type="button" onClick={it.go} className="grid grid-cols-[52px_minmax(0,1fr)_auto] items-center gap-3 px-1 py-2 text-left">
                <SevBadge sev={it.sev} />
                <span className="truncate">{it.what}</span>
                <span className="text-xs whitespace-nowrap text-muted-foreground">{it.src}</span>
              </button>
              <div className="flex justify-center">
                {it.finding && (
                  <ExcludeIconButton
                    label="Exclude finding"
                    onClick={() => exclude({ kind: "finding", value: it.finding!.text, module: it.finding!.module, title: "Exclude finding", hint: it.finding!.why })}
                  />
                )}
              </div>
            </div>
          ))
        ) : (
          <p className="px-1 py-3.5 text-muted-foreground">No medium or high findings yet. Run all checks to populate scan results.</p>
        )}
      </div>
    </div>
  )
}
