import { useEffect, useMemo, useRef } from "react"
import { Alert02Icon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PageTitle, PlainHead, SectionTitle, ToggleLabel } from "@/components/common"
import { ExcludedTag, ExcludeIconButton, RemoveExclusionButton, useExclusions } from "@/components/exclusions"
import { LevelDot, SevCounts } from "@/components/sev"
import { fmtTime, SEVN } from "@/lib/format"
import { cn } from "@/lib/utils"
import type { ModuleDetail, ModuleSummary } from "@/lib/types"
import { ExplainButton } from "@/features/investigations/explain"
import { findingTarget } from "@/features/investigations/targets"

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
  return <span className="text-xs text-muted-foreground">Not run</span>
}

const LINE_CLASS = ["", "shadow-[inset_3px_0_0_var(--sev-low)]", "bg-med/10 shadow-[inset_3px_0_0_var(--sev-med)]", "bg-high/12 shadow-[inset_3px_0_0_var(--sev-high)]"]

function TextOutput({ d, flaggedOnly, focus }: { d: ModuleDetail; flaggedOnly: boolean; focus: FocusLine | null }) {
  const ref = useRef<HTMLPreElement>(null)
  const text = d.text || ""
  const focusLine = focus?.line
  const body = useMemo(() => {
    const byLine = new Map<number, number>()
    for (const f of d.flags || []) byLine.set(f.line, Math.max(byLine.get(f.line) ?? -1, SEVN[f.sev]))
    return text.split("\n").map((l, i) => {
      const sec = /^=+ .+ =+$/.test(l.trim())
      const f = byLine.get(i) ?? -1
      const hide = flaggedOnly && !sec && f < 1 && i !== focusLine
      return (
        <div
          key={i}
          data-line={i}
          className={cn(
            "min-h-[1.5em] px-3 whitespace-pre",
            sec ? "mt-1.5 font-medium text-info" : f >= 1 && LINE_CLASS[f],
            i === focusLine && "outline outline-1 -outline-offset-1 outline-ring/60",
            hide && "hidden",
          )}
        >
          {l || " "}
        </div>
      )
    })
  }, [text, d.flags, flaggedOnly, focusLine])

  // A running module streams output: keep the newest lines in view.
  useEffect(() => {
    if (d.status === "running" && ref.current) ref.current.scrollTop = ref.current.scrollHeight
  }, [d.status, text])

  useEffect(() => {
    if (focus) ref.current?.querySelector(`[data-line="${focus.line}"]`)?.scrollIntoView({ block: "center" })
  }, [focus])

  return (
    <pre ref={ref} className="m-0 max-h-[calc(100vh-220px)] overflow-auto rounded-lg border bg-panel py-2.5 font-mono text-xs leading-normal">
      {body}
    </pre>
  )
}

function TableOutput({ d, flaggedOnly, focus }: { d: ModuleDetail; flaggedOnly: boolean; focus: FocusLine | null }) {
  const ref = useRef<HTMLDivElement>(null)
  const { exclude } = useExclusions()
  const t = d.table!

  useEffect(() => {
    if (focus) ref.current?.querySelector(`[data-line="${focus.line}"]`)?.scrollIntoView({ block: "center" })
  }, [focus])

  return (
    <div ref={ref} className="max-h-[calc(100vh-230px)] overflow-auto rounded-lg border">
      <Table className="table-fixed" containerClassName="overflow-visible">
        <TableHeader className={headerClass}>
          <TableRow className="hover:bg-transparent">
            <PlainHead className="w-8" />
            <PlainHead className="w-32">
              <span className="sr-only">Exclusion</span>
            </PlainHead>
            {t.columns.map((c) => (
              <PlainHead key={c} className="w-40">
                {c}
              </PlainHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody>
          {t.rows.map((r, i) =>
            flaggedOnly && r.level < 1 && i !== focus?.line ? null : (
              <TableRow
                key={i}
                data-line={i}
                title={(r.excluded ? r.excludedFlags ?? [] : r.flags).map((f) => f[1]).join("; ")}
                className={cn("[&>td]:px-2 [&>td]:py-1.5", i === focus?.line && "bg-selected hover:bg-selected")}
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
                      <span className="flex items-center">
                        <ExplainButton icon label="Explain this row" target={() => findingTarget(d.id, r.key)} />
                        <ExcludeIconButton
                          label="Exclude this row"
                          onClick={() =>
                            exclude({ kind: "finding", value: r.key, module: d.id, title: "Exclude finding", hint: r.flags.map((f) => f[1]).join("; ") })
                          }
                        />
                      </span>
                    )
                  )}
                </TableCell>
                {r.cells.map((c, j) => (
                  <TableCell key={j} className={cn("truncate font-mono", r.excluded && "text-muted-foreground opacity-70")} title={c}>
                    {c}
                  </TableCell>
                ))}
              </TableRow>
            ),
          )}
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
        Each module runs on demand and keeps its last result. Findings are graded by rules tuned for this machine; a flag means "look at this", not "this is
        malware".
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
              "grid cursor-pointer grid-cols-[minmax(0,1fr)_160px_130px_76px] items-center gap-4 border-b px-4 py-2.5 outline-none last:border-b-0 hover:bg-muted/50 focus-visible:bg-muted/50",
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
        <>
          <SectionTitle>
            {d.name} output
            <ToggleLabel checked={flaggedOnly} onChange={setFlaggedOnly}>
              Flagged lines only
            </ToggleLabel>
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
          {d.table ? (
            <TableOutput key={d.id} d={d} flaggedOnly={flaggedOnly} focus={focus} />
          ) : (
            <TextOutput key={d.id} d={d} flaggedOnly={flaggedOnly} focus={focus} />
          )}
        </>
      )}
    </div>
  )
}
