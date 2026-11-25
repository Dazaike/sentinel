import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { excludedRowClass, FilterBar, headerClass, rowClass, SortHead } from "@/components/common"
import { ExcludedTag } from "@/components/exclusions"
import { LevelDot } from "@/components/sev"
import { cn } from "@/lib/utils"
import { mb, sortRows } from "@/lib/format"
import type { Live, Selection, SortState } from "@/lib/types"

export function ProcessesView({
  live,
  sel,
  select,
  q,
  setQ,
  flaggedOnly,
  setFlaggedOnly,
  sort,
  onSort,
}: {
  live: Live
  sel: Selection
  select: (pid: number) => void
  q: string
  setQ: (v: string) => void
  flaggedOnly: boolean
  setFlaggedOnly: (v: boolean) => void
  sort: SortState
  onSort: (col: string) => void
}) {
  const ql = q.toLowerCase()
  const rows = sortRows(
    live.procs
      .filter((p) => (!flaggedOnly || p.level >= 1) && (!ql || `${p.name} ${p.pid} ${p.path} ${p.sig?.signer} ${p.cmd}`.toLowerCase().includes(ql)))
      .map((p) => ({ ...p, signer: p.sig?.signer || "" })),
    sort,
  )
  const head = (col: string, label: string, className: string) => (
    <SortHead col={col} sort={sort} onSort={onSort} className={className}>
      {label}
    </SortHead>
  )

  return (
    <div className="flex h-full flex-col">
      <FilterBar
        q={q}
        onQ={setQ}
        placeholder="Filter by name, PID, path, signer"
        flaggedOnly={flaggedOnly}
        onFlaggedOnly={setFlaggedOnly}
        count={`${rows.length} of ${live.procs.length}`}
      />
      <div className="min-h-0 flex-1 overflow-auto px-3 pb-8">
        <Table className="table-fixed" containerClassName="overflow-visible">
          <TableHeader className={headerClass}>
            <TableRow className="hover:bg-transparent">
              {head("level", "", "w-8")}
              {head("name", "Name", "w-[18%]")}
              {head("pid", "PID", "w-16")}
              {head("cpuPct", "CPU", "w-15")}
              {head("mem", "Memory", "w-20")}
              {head("signer", "Signer", "w-[20%]")}
              {head("ext", "Net", "w-12")}
              {head("path", "Path", "")}
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((p) => (
              <TableRow
                key={p.pid}
                data-state={sel?.type === "proc" && sel.id === p.pid ? "selected" : undefined}
                className={cn(rowClass, p.excluded && excludedRowClass)}
                onClick={() => select(p.pid)}
              >
                <TableCell>
                  <LevelDot level={p.level} />
                </TableCell>
                <TableCell className="truncate">
                  {p.name}
                  {p.excluded && <ExcludedTag className="ml-1.5" />}
                </TableCell>
                <TableCell className="tnum font-mono text-muted-foreground">{p.pid}</TableCell>
                <TableCell className="tnum font-mono">{p.cpuPct ? p.cpuPct.toFixed(1) : ""}</TableCell>
                <TableCell className="tnum font-mono text-muted-foreground">{mb(p.mem)}</TableCell>
                <TableCell className="truncate text-muted-foreground" title={p.sig ? `${p.sig.status}${p.sig.signer ? " · " + p.sig.signer : ""}` : undefined}>
                  {p.sig ? p.sig.status === "Valid" ? p.sig.signer : <span className={p.excluded ? undefined : "text-med"}>{p.sig.status}</span> : p.path ? "…" : ""}
                </TableCell>
                <TableCell className="tnum font-mono">{p.ext || ""}</TableCell>
                <TableCell className="truncate font-mono text-muted-foreground" title={p.path ?? undefined}>
                  {p.path || ""}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {!rows.length && <p className="px-2 py-4 text-muted-foreground">No processes match.</p>}
      </div>
    </div>
  )
}
