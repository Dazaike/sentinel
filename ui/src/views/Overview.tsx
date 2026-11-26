import { useState, type CSSProperties, type ReactNode } from "react"
import {
  Alert02Icon,
  ArrowRight01Icon,
  CheckmarkCircle02Icon,
  FileSearchIcon,
  FolderSearchIcon,
  Radar01Icon,
  SearchVisualIcon,
  TestTube01Icon,
  UserShield01Icon,
} from "@hugeicons/core-free-icons"
import type { IconSvgElement } from "@hugeicons/react"
import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { Icon, PageTitle, SectionTitle } from "@/components/common"
import { ExcludeIconButton, useExclusions } from "@/components/exclusions"
import { LineDetail } from "@/components/LineDetail"
import { LevelDot, SevBadge } from "@/components/sev"
import { appName, capLabel, connKey, fmtTime, isLoopback, SEVN } from "@/lib/format"
import { cn } from "@/lib/utils"
import type { FlagTuple, Live, ModuleSummary, Sev, View } from "@/lib/types"
import { connTarget, procTarget, type TargetResult } from "@/features/investigations/targets"
import { useAppNav } from "@/features/shared/nav"

export interface ReviewItem {
  id: string
  sev: Sev
  what: string
  src: string
  /** Opens the item in its own screen (Processes, Network, or the scan with the line focused). */
  go: () => void
  goLabel: string
  /** Full text of the finding or a one-line description, used for the expanded view. */
  text: string
  flags: FlagTuple[]
  section?: string
  /** Detail fields for live items (process, connection). */
  cells?: { name: string; value: string }[]
  target?: () => TargetResult
  /** Module findings can be excluded; live items are excluded from the Inspector. */
  finding?: { module: string; text: string; why: string }
  moduleId?: string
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
      if (SEVN[s] >= 2)
        items.push({
          id: `proc|${p.pid}|${why}`,
          sev: s,
          what: `${p.name} (${p.pid}): ${why}`,
          src: "Process",
          go: () => select("proc", p.pid, "processes"),
          goLabel: "Open in Processes",
          text: `${p.name} (${p.pid})`,
          flags: [[s, why]],
          cells: [
            { name: "Program", value: p.name },
            { name: "Path", value: p.path ?? "" },
            { name: "Command line", value: p.cmd ?? "" },
            { name: "Process ID", value: String(p.pid) },
            { name: "Signature", value: p.sig ? `${p.sig.status}${p.sig.signer ? ` (${p.sig.signer})` : ""}` : "" },
          ],
          target: () => procTarget(p),
        })
  for (const c of live.conns)
    for (const [s, why] of c.flags)
      if (SEVN[s] >= 2)
        items.push({
          id: `conn|${connKey(c)}|${why}`,
          sev: s,
          what: `${c.name} → ${c.ra}:${c.rp}: ${why}`,
          src: "Network",
          go: () => select("conn", connKey(c), "network"),
          goLabel: "Open in Network",
          text: `${c.name} → ${c.ra}:${c.rp}`,
          flags: [[s, why]],
          cells: [
            { name: "Program", value: c.name },
            { name: "Remote address", value: `${c.ra}:${c.rp}` },
            { name: "Host name", value: c.host },
            { name: "Local address", value: `${c.la}:${c.lp}` },
            { name: "State", value: c.st },
          ],
          target: () => connTarget(c),
        })
  for (const m of modules)
    for (const f of m.top)
      items.push({
        id: `mod|${m.id}|${f.line}|${f.text}`,
        sev: f.sev,
        what: `${f.why}: ${f.text}`,
        src: m.name,
        go: () => openModule(m.id, f.line),
        goLabel: `Open in ${m.name}`,
        text: f.text,
        flags: [[f.sev, f.why]],
        section: f.section,
        finding: { module: m.id, text: f.text, why: f.why },
        moduleId: m.id,
      })
  return items.sort((a, b) => SEVN[b.sev] - SEVN[a.sev])
}

type Tone = "" | "h" | "m" | "ok"
const TONE: Record<Tone, string> = { "": "text-foreground", h: "text-high", m: "text-med", ok: "text-ok" }

const stagger = (i: number): CSSProperties => ({ animationDelay: `${i * 35}ms`, animationFillMode: "backwards" })
const ENTER = "animate-in fade-in slide-in-from-bottom-1 duration-300 motion-reduce:animate-none"

function Stat({ n, label, hint, tone, onClick, i }: { n: number; label: string; hint: string; tone: Tone; onClick: () => void; i: number }) {
  return (
    <button
      type="button"
      onClick={onClick}
      title={hint}
      style={stagger(i)}
      className={cn("flex flex-col items-start gap-1 border-r px-4 py-3.5 text-left transition-colors last:border-r-0 hover:bg-muted/50", ENTER)}
    >
      <span className={cn("tnum font-mono text-2xl leading-none font-medium", TONE[tone])}>{n}</span>
      <span className="text-xs text-muted-foreground">{label}</span>
    </button>
  )
}

function Banner({ tone, children, action, onAction, icon }: { tone: "bad" | "warn"; children: ReactNode; action: string; onAction: () => void; icon: IconSvgElement }) {
  return (
    <div
      role="status"
      className={cn(
        "mb-3 flex items-center gap-3 rounded-lg border px-3.5 py-2.5 text-[13px]",
        ENTER,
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

function Tile({ icon, title, children, onClick, i }: { icon: IconSvgElement; title: string; children: ReactNode; onClick: () => void; i: number }) {
  return (
    <button
      type="button"
      onClick={onClick}
      style={stagger(i)}
      className={cn(
        "group flex flex-col items-start gap-1.5 rounded-lg border bg-panel px-3.5 py-3 text-left transition-all hover:-translate-y-px hover:border-ring/40 hover:bg-muted/40 motion-reduce:transition-none motion-reduce:hover:translate-y-0",
        ENTER,
      )}
    >
      <span className="flex items-center gap-2 text-[13px] font-medium">
        <span className="flex size-6 items-center justify-center rounded-md bg-muted text-info transition-colors group-hover:bg-selected">
          <Icon icon={icon} className="size-3.5" />
        </span>
        {title}
      </span>
      <span className="text-xs leading-relaxed text-muted-foreground">{children}</span>
    </button>
  )
}

export function OverviewView({
  live,
  modules,
  items,
  go,
  elevate,
  runAll,
  scanning,
}: {
  live: Live
  modules: ModuleSummary[]
  items: ReviewItem[]
  go: (v: View) => void
  elevate: () => void
  runAll: () => void
  scanning: boolean
}) {
  const { exclude } = useExclusions()
  const nav = useAppNav()
  const [open, setOpen] = useState<string | null>(null)
  const capNow = live.consent.filter((c) => c.inUse)
  const ext = live.conns.filter((c) => c.st === "Established" && c.public).length
  const listen = live.conns.filter((c) => c.st === "Listen" && !isLoopback(c.la)).length
  const sh = modules.reduce((a, m) => a + m.counts.high, 0)
  const sm = modules.reduce((a, m) => a + m.counts.med, 0)
  const ran = modules.filter((m) => m.status === "done").length
  const flagged = live.procs.filter((p) => p.level >= 2).length
  const high = items.filter((i) => i.sev === "high").length
  const med = items.filter((i) => i.sev === "med").length
  const d = live.defender || {}

  const status =
    high > 0
      ? { tone: "bad" as const, title: `${high} high-risk ${high === 1 ? "item needs" : "items need"} your attention`, body: "Open an item below, check what it is, and investigate it. A flag means look closer, not that it is malware." }
      : med > 0
        ? { tone: "warn" as const, title: `${med} ${med === 1 ? "item is" : "items are"} worth a look`, body: "Nothing high-risk is flagged right now. The items below are unusual rather than dangerous." }
        : ran === 0
          ? { tone: "idle" as const, title: "No scans have been run yet", body: "The live monitor is watching processes and connections. Run all checks to also inspect startup entries, tasks, network settings and unsigned programs." }
          : { tone: "ok" as const, title: "Nothing high or medium is flagged", body: "That means the checks that ran found nothing obvious. It is not proof that this PC is clean." }
  const toneClass = { bad: "border-high/40 bg-high/6", warn: "border-med/35 bg-med/6", ok: "border-ok/30 bg-ok/6", idle: "bg-panel" }[status.tone]
  const toneIcon = { bad: Alert02Icon, warn: Alert02Icon, ok: CheckmarkCircle02Icon, idle: Radar01Icon }[status.tone]
  const toneText = { bad: "text-high", warn: "text-med", ok: "text-ok", idle: "text-info" }[status.tone]

  return (
    <div className="h-full overflow-auto px-6 pt-5 pb-10">
      <PageTitle title="Overview">
        A live picture of this PC, plus what the scans found. Click any number to see what is behind it, or click a finding below to open it and investigate.
      </PageTitle>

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

      <div className={cn("flex items-center gap-3.5 rounded-lg border px-4 py-3.5", ENTER, toneClass)}>
        <span className="flex size-9 shrink-0 items-center justify-center rounded-full bg-background/50">
          <Icon icon={toneIcon} className={cn("size-5", toneText)} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="text-sm font-medium">{status.title}</div>
          <p className="mt-0.5 text-xs text-muted-foreground">{status.body}</p>
        </div>
        <Button size="lg" disabled={scanning} onClick={runAll}>
          {scanning ? <Spinner className="size-3.5" /> : <Icon icon={Radar01Icon} className="size-3.5" />}
          {scanning ? "Scanning…" : ran === 0 ? "Run all checks" : "Rescan"}
        </Button>
      </div>

      <div className="mt-3 grid grid-cols-3 overflow-hidden rounded-lg border bg-panel xl:grid-cols-6 max-xl:[&>button:nth-child(-n+3)]:border-b max-xl:[&>button:nth-child(3)]:border-r-0">
        <Stat i={0} n={live.procs.length} label="Processes" hint="Every program running right now" tone="" onClick={() => go("processes")} />
        <Stat
          i={1}
          n={flagged}
          label="Flagged processes"
          hint="Running programs that matched a detection rule"
          tone={live.procs.some((p) => p.level >= 3) ? "h" : flagged ? "m" : "ok"}
          onClick={() => go("processes")}
        />
        <Stat i={2} n={ext} label="Internet connections" hint="Connections open to public addresses right now" tone="" onClick={() => go("network")} />
        <Stat i={3} n={listen} label="Open listening ports" hint="Programs waiting for incoming connections from other devices" tone={listen ? "m" : "ok"} onClick={() => go("network")} />
        <Stat i={4} n={capNow.length} label="Capturing now" hint="Apps using the camera, microphone or screen capture" tone={capNow.length ? "h" : "ok"} onClick={() => go("capture")} />
        <Stat i={5} n={sh + sm} label={`Scan findings (${ran}/${modules.length} run)`} hint="High and medium findings from completed scans" tone={sh ? "h" : sm ? "m" : "ok"} onClick={() => go("scans")} />
      </div>

      <SectionTitle>Investigate</SectionTitle>
      <div className="grid gap-2.5 sm:grid-cols-2 xl:grid-cols-4">
        <Tile i={0} icon={SearchVisualIcon} title="Ask about anything" onClick={() => nav.newInvestigation({ mode: "ask" })}>
          Type a file name, address or question. Sentinel searches this PC and explains what it finds.
        </Tile>
        <Tile i={1} icon={FolderSearchIcon} title="Scan a folder" onClick={() => nav.newInvestigation({ mode: "folder" })}>
          Check every program in a folder for signs of malware. Nothing is run.
        </Tile>
        <Tile i={2} icon={FileSearchIcon} title="Check a file" onClick={() => nav.newInvestigation({ mode: "file" })}>
          Drop an EXE or script to analyse it. It does not need to be running.
        </Tile>
        <Tile i={3} icon={TestTube01Icon} title="Sandbox lab" onClick={() => nav.go("sandbox")}>
          Run a suspicious file in an isolated box with the network turned off and see what it does.
        </Tile>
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
        {items.length > 0 && <span className="ml-auto text-[11px] font-normal text-muted-foreground">Click an item to open it</span>}
      </SectionTitle>
      <div className="border-t">
        {items.length ? (
          items.slice(0, 120).map((it, i) => {
            const isOpen = open === it.id
            return (
              <div key={it.id} style={i < 12 ? stagger(i) : undefined} className={cn("border-b", i < 12 && ENTER)}>
                <div className={cn("grid grid-cols-[minmax(0,1fr)_32px] items-center transition-colors hover:bg-muted/50", isOpen && "bg-muted/40")}>
                  <button
                    type="button"
                    aria-expanded={isOpen}
                    onClick={() => setOpen(isOpen ? null : it.id)}
                    className="grid grid-cols-[14px_52px_minmax(0,1fr)_auto] items-center gap-3 px-1 py-2 text-left"
                  >
                    <Icon icon={ArrowRight01Icon} className={cn("size-3 text-muted-foreground transition-transform", isOpen && "rotate-90")} />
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
                {isOpen && (
                  <div className="px-1 pt-1 pb-3">
                    <LineDetail
                      moduleId={it.moduleId}
                      moduleName={it.src}
                      text={it.text}
                      findingKey={it.finding?.text}
                      flags={it.flags}
                      section={it.section}
                      cells={it.cells}
                      target={it.target}
                      open={{ label: it.goLabel, run: it.go }}
                      investigateLabel="Investigate"
                      onExclude={
                        it.finding
                          ? () => exclude({ kind: "finding", value: it.finding!.text, module: it.finding!.module, title: "Exclude finding", hint: it.finding!.why })
                          : undefined
                      }
                    />
                  </div>
                )}
              </div>
            )
          })
        ) : (
          <p className="px-1 py-3.5 text-muted-foreground">No medium or high findings yet. Run all checks to populate scan results.</p>
        )}
      </div>
    </div>
  )
}
