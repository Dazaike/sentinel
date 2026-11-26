import { Fragment, useEffect, useMemo, useRef, useState } from "react"
import { Alert02Icon, ArrowRight01Icon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PageTitle, PlainHead, SectionTitle, ToggleLabel } from "@/components/common"
import { ExcludedTag, ExcludeIconButton, RemoveExclusionButton, useExclusions } from "@/components/exclusions"
import { LineDetail } from "@/components/LineDetail"
import { LevelDot, SevCounts } from "@/components/sev"
import { fmtTime, SEVN } from "@/lib/format"
import { cn } from "@/lib/utils"
import type { ModFlag, ModuleDetail, ModuleSummary } from "@/lib/types"

export interface FocusLine {
  line: number
  n: number
}

function ModStatus({ m }: { m: ModuleSummary }) {
  if (m.status === "running")
    return (
      <span className="flex items-center gap-1.5 text-xs text-info">
        <Spinner className="size-3.5" />
        Running
      </span>
    )
  if (m.status === "error") return <span className="text-xs text-high">Error</span>
  if (m.status === "done")
    return (
      <span className="text-xs text-muted-foreground">
        Done {fmtTime(m.finished)}
        {m.ranElevated === false && m.admin && <span className="block text-med">ran without admin</span>}
      </span>
    )
  return <span className="text-xs text-muted-foreground">Not run yet</span>
}

const LINE_CLASS = ["", "shadow-[inset_3px_0_0_var(--sev-low)]", "bg-med/10 shadow-[inset_3px_0_0_var(--sev-med)]", "bg-high/12 shadow-[inset_3px_0_0_var(--sev-high)]"]

const SECTION_RE = /^=+ (.+) =+$/

function TextOutput({ d, flaggedOnly, focus }: { d: ModuleDetail; flaggedOnly: boolean; focus: FocusLine | null }) {
  const ref = useRef<HTMLDivElement>(null)
  const { exclude } = useExclusions()
  const [open, setOpen] = useState<number | null>(null)
  const text = d.text || ""
  const focusLine = focus?.line

  // A line chosen from the overview opens straight away.
  useEffect(() => {
    if (focus) setOpen(focus.line)
  }, [focus])

  const lines = useMemo(() => {
    const byLine = new Map<number, ModFlag[]>()
    for (const f of d.flags || []) byLine.set(f.line, [...(byLine.get(f.line) ?? []), f])
    let section = ""
    return text.split("\n").map((l, i) => {
      const sec = SECTION_RE.exec(l.trim())
      if (sec) section = sec[1]
      const flags = byLine.get(i) ?? []
      return { l, i, isSection: !!sec, section, flags, level: Math.max(-1, ...flags.map((f) => SEVN[f.sev])) }
    })
  }, [text, d.flags])

  // A running module streams output: keep the newest lines in view.
  useEffect(() => {
    if (d.status === "running" && ref.current) ref.current.scrollTop = ref.current.scrollHeight
  }, [d.status, text])

  useEffect(() => {
    if (focus) ref.current?.querySelector(`[data-line="${focus.line}"]`)?.scrollIntoView({ block: "center" })
  }, [focus])

  return (
    <div ref={ref} className="max-h-[calc(100vh-220px)] overflow-auto rounded-lg border bg-panel py-2.5 font-mono text-xs leading-normal">
      {lines.map(({ l, i, isSection, section, flags, level }) => {
        const hide = flaggedOnly && !isSection && level < 1 && i !== focusLine
        if (hide) return null
        if (isSection || !l.trim())
          return (
            <div key={i} data-line={i} className={cn("min-h-[1.5em] px-3 whitespace-pre", isSection && "mt-1.5 font-medium text-info")}>
              {l || " "}
            </div>
          )
        const isOpen = open === i
        const first = flags[0]
        return (
          <div key={i} data-line={i}>
            <div
              role="button"
              tabIndex={0}
              aria-expanded={isOpen}
              title="Click to open this line"
              onClick={() => setOpen(isOpen ? null : i)}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault()
                  setOpen(isOpen ? null : i)
                }
              }}
              className={cn(
                "group flex min-h-[1.5em] cursor-pointer items-start gap-1.5 px-3 whitespace-pre outline-none transition-colors hover:bg-muted/50 focus-visible:bg-muted/50",
                level >= 1 && LINE_CLASS[level],
                isOpen && "bg-selected hover:bg-selected",
                i === focusLine && !isOpen && "outline outline-1 -outline-offset-1 outline-ring/60",
              )}
            >
              <Icon icon={ArrowRight01Icon} className={cn("mt-[3px] size-3 text-muted-foreground opacity-0 transition-all group-hover:opacity-100 group-focus-visible:opacity-100", isOpen && "rotate-90 opacity-100")} />
              <span className="min-w-0 flex-1">{l}</span>
            </div>
            {isOpen && (
              <div className="px-3 pt-1 pb-2.5">
                <LineDetail
                  moduleId={d.id}
                  moduleName={d.name}
                  text={l}
                  findingKey={first?.text}
                  flags={flags.map((f) => [f.sev, f.why])}
                  section={section}
                  onExclude={
                    first ? () => exclude({ kind: "finding", value: first.text, module: d.id, title: "Exclude finding", hint: flags.map((f) => f.why).join("; ") }) : undefined
                  }
                />
              </div>
            )}
          </div>
        )
      })}
    </div>
  )
}

function TableOutput({ d, flaggedOnly, focus }: { d: ModuleDetail; flaggedOnly: boolean; focus: FocusLine | null }) {
  const ref = useRef<HTMLDivElement>(null)
  const { exclude } = useExclusions()
  const [open, setOpen] = useState<number | null>(null)
  const t = d.table!

  useEffect(() => {
    if (focus) {
      setOpen(focus.line)
      ref.current?.querySelector(`[data-line="${focus.line}"]`)?.scrollIntoView({ block: "center" })
    }
  }, [focus])

  return (
    <div ref={ref} className="max-h-[calc(100vh-230px)] overflow-auto rounded-lg border">
      <Table className="table-fixed" containerClassName="overflow-visible">
        <TableHeader className={headerClass}>
          <TableRow className="hover:bg-transparent">
            <PlainHead className="w-8" />
            <PlainHead className="w-32">
              <span className="sr-only">Actions</span>
            </PlainHead>
            {t.columns.map((c) => (
              <PlainHead key={c} className="w-40">
                {c}
              </PlainHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody>
          {t.rows.map((r, i) => {
            if (flaggedOnly && r.level < 1 && i !== focus?.line) return null
            const isOpen = open === i
            const flags = r.excluded ? (r.excludedFlags ?? []) : r.flags
            return (
              <Fragment key={i}>
                <TableRow
                  data-line={i}
                  aria-expanded={isOpen}
                  title={flags.map((f) => f[1]).join("; ") || "Click to open this row"}
                  onClick={() => setOpen(isOpen ? null : i)}
                  className={cn("cursor-pointer [&>td]:px-2 [&>td]:py-1.5", (isOpen || i === focus?.line) && "bg-selected hover:bg-selected")}
                >
                  <TableCell className={r.excluded && "opacity-55"}>
                    <LevelDot level={r.level} />
                  </TableCell>
                  <TableCell>
                    {r.excluded ? (
                      <span className="flex items-center gap-1.5">
                        <ExcludedTag />
                        <RemoveExclusionButton id={r.excluded.id} size="sm" label="Remove" />
                      </span>
                    ) : (
                      r.flags.length > 0 && (
                        <ExcludeIconButton
                          label="Exclude this row"
                          onClick={() => exclude({ kind: "finding", value: r.key, module: d.id, title: "Exclude finding", hint: r.flags.map((f) => f[1]).join("; ") })}
                        />
                      )
                    )}
                  </TableCell>
                  {r.cells.map((c, j) => (
                    <TableCell key={j} className={cn("truncate font-mono", r.excluded && "text-muted-foreground opacity-70")} title={c}>
                      {c}
                    </TableCell>
                  ))}
                </TableRow>
                {isOpen && (
                  <TableRow className="hover:bg-transparent">
                    <TableCell colSpan={2 + t.columns.length} className="px-3 py-2.5 whitespace-normal">
                      <LineDetail
                        moduleId={d.id}
                        moduleName={d.name}
                        text={r.key}
                        findingKey={r.key}
                        flags={flags}
                        cells={t.columns.map((name, j) => ({ name, value: r.cells[j] ?? "" }))}
                      />
                    </TableCell>
                  </TableRow>
                )}
              </Fragment>
            )
          })}
        </TableBody>
      </Table>
    </div>
  )
}

export function ScansView({
  modules,
  modSel,
  detail,
  openModule,
  run,
  flaggedOnly,
  setFlaggedOnly,
  focus,
}: {
  modules: ModuleSummary[]
  modSel: string | null
  detail: ModuleDetail | null
  openModule: (id: string) => void
  run: (id: string) => void
  flaggedOnly: boolean
  setFlaggedOnly: (v: boolean) => void
  focus: FocusLine | null
}) {
  const d = detail && detail.id === modSel ? detail : null
  return (
    <div className="h-full overflow-auto px-6 pt-5 pb-10">
      <PageTitle title="Scans">
        Each scan checks one area of this PC (startup entries, tasks, network settings, unsigned programs...) and keeps its last result. A flag means "look at
        this", not "this is malware". Open a scan, then click any line of its output to see what is in it and investigate it.
      </PageTitle>
      <div className="overflow-hidden rounded-lg border bg-panel">
        {modules.map((m) => (
          <div
            key={m.id}
            role="button"
            tabIndex={0}
            aria-pressed={modSel === m.id}
            onClick={() => openModule(m.id)}
            onKeyDown={(e) => {
              if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) {
                e.preventDefault()
                openModule(m.id)
              }
            }}
            className={cn(
              "grid cursor-pointer grid-cols-[minmax(0,1fr)_160px_130px_76px] items-center gap-4 border-b px-4 py-2.5 outline-none transition-colors last:border-b-0 hover:bg-muted/50 focus-visible:bg-muted/50",
              modSel === m.id && "bg-selected hover:bg-selected",
            )}
          >
            <div className="min-w-0">
              <div className="flex items-center gap-2 font-medium">
                {m.name}
                {m.admin && <span className="rounded-sm border px-1 font-mono text-[10px] font-normal text-muted-foreground">admin</span>}
              </div>
              <div className="mt-0.5 text-xs text-muted-foreground">{m.desc}</div>
            </div>
            <ModStatus m={m} />
            <div>{(m.status === "done" || m.status === "error") && <SevCounts high={m.counts.high} med={m.counts.med} />}</div>
            <div className="flex justify-end">
              <Button
                variant="outline"
                disabled={m.status === "running"}
                onClick={(e) => {
                  e.stopPropagation()
                  run(m.id)
                }}
              >
                {m.status === "idle" ? "Run" : "Rerun"}
              </Button>
            </div>
          </div>
        ))}
      </div>

      {d && (
        <div key={d.id} className="animate-in fade-in slide-in-from-bottom-1 duration-200 motion-reduce:animate-none">
          <SectionTitle>
            {d.name} output
            <ToggleLabel checked={flaggedOnly} onChange={setFlaggedOnly}>
              Flagged lines only
            </ToggleLabel>
            <span className="ml-auto text-[11px] font-normal text-muted-foreground">Click a line to open it</span>
          </SectionTitle>
          {d.error && (
            <div role="alert" className="mb-3 flex items-center gap-3 rounded-lg border border-high/40 bg-high/6 px-3.5 py-2.5">
              <Icon icon={Alert02Icon} className="text-high" />
              <span className="font-mono text-xs break-all">
                {d.error}
                {/740|elevation|Access is denied/i.test(d.error) && " (needs administrator: use Restart as admin)"}
              </span>
            </div>
          )}
          {d.table ? <TableOutput d={d} flaggedOnly={flaggedOnly} focus={focus} /> : <TextOutput d={d} flaggedOnly={flaggedOnly} focus={focus} />}
        </div>
      )}
    </div>
  )
}
