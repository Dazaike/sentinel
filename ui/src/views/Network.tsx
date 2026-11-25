import type { ReactNode } from "react"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { excludedRowClass, FilterBar, headerClass, PlainHead, rowClass, SectionTitle, SortHead } from "@/components/common"
import { ExcludedTag } from "@/components/exclusions"
import { LevelDot } from "@/components/sev"
import { cn } from "@/lib/utils"
import { connKey, isLoopback, sortRows } from "@/lib/format"
import type { Conn, Live, Selection, SortState } from "@/lib/types"

function exposure(c: Conn) {
  if (isLoopback(c.la)) return "This PC only"
  if (c.la === "0.0.0.0" || c.la === "::") return <span className={c.excluded ? undefined : "text-med"}>All networks</span>
  return "Specific interface"
}

function ProcCell({ c }: { c: Conn }) {
  return (
    <TableCell className="truncate">
      {c.name} <span className="tnum font-mono text-[11px] text-muted-foreground">{c.pid}</span>
      {c.excluded && <ExcludedTag className="ml-1.5" />}
    </TableCell>
  )
}

export function NetworkView({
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
  select: (key: string) => void
  q: string
  setQ: (v: string) => void
  flaggedOnly: boolean
  setFlaggedOnly: (v: boolean) => void
  sort: SortState
  onSort: (col: string) => void
}) {
  const ql = q.toLowerCase()
  const match = (c: Conn) => (!flaggedOnly || c.level >= 1) && (!ql || `${c.name} ${c.pid} ${c.ra} ${c.host} ${c.rp} ${c.lp}`.toLowerCase().includes(ql))
  const est = sortRows(
    live.conns.filter((c) => c.st !== "Listen" && !isLoopback(c.ra)).filter(match),
    sort,
  )
  const lis = live.conns.filter((c) => c.st === "Listen").filter(match).sort((a, b) => b.level - a.level || a.lp - b.lp)
  const row = (c: Conn, cells: ReactNode) => {
    const k = connKey(c)
    return (
      <TableRow
        key={k}
        data-state={sel?.type === "conn" && sel.id === k ? "selected" : undefined}
        className={cn(rowClass, c.excluded && excludedRowClass)}
        onClick={() => select(k)}
      >
        {cells}
      </TableRow>
    )
  }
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
        placeholder="Filter by process, IP, host, port"
        flaggedOnly={flaggedOnly}
        onFlaggedOnly={setFlaggedOnly}
        count={`${est.length} connections, ${lis.length} listeners`}
      />
      <div className="min-h-0 flex-1 overflow-auto px-3 pb-8">
        <Table className="table-fixed" containerClassName="overflow-visible">
          <TableHeader className={headerClass}>
            <TableRow className="hover:bg-transparent">
              {head("level", "", "w-8")}
              {head("name", "Process", "w-[18%]")}
              {head("ra", "Remote", "w-[18%]")}
              {head("rp", "Port", "w-16")}
              {head("host", "Host", "")}
              {head("st", "State", "w-24")}
            </TableRow>
          </TableHeader>
          <TableBody>
            {est.map((c) =>
              row(
                c,
                <>
                  <TableCell>
                    <LevelDot level={c.level} />
                  </TableCell>
                  <ProcCell c={c} />
                  <TableCell className="truncate font-mono">{c.ra}</TableCell>
                  <TableCell className="tnum font-mono">{c.rp}</TableCell>
                  <TableCell className="truncate text-muted-foreground" title={c.host || undefined}>
                    {c.public ? c.host || "…" : "LAN"}
                  </TableCell>
                  <TableCell className="text-muted-foreground">{c.st}</TableCell>
                </>,
              ),
            )}
          </TableBody>
        </Table>
        {!est.length && <p className="px-2 py-4 text-muted-foreground">No connections match.</p>}

        <SectionTitle className="px-2">
          Listening <span className="tnum font-mono text-xs font-normal text-muted-foreground">{lis.length}</span>
        </SectionTitle>
        <Table className="table-fixed" containerClassName="overflow-visible">
          <TableHeader className={headerClass}>
            <TableRow className="hover:bg-transparent">
              <PlainHead className="w-8" />
              <PlainHead className="w-[18%]">Process</PlainHead>
              <PlainHead className="w-[18%]">Address</PlainHead>
              <PlainHead className="w-16">Port</PlainHead>
              <PlainHead>Exposure</PlainHead>
              <PlainHead className="w-24">Proto</PlainHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {lis.map((c) =>
              row(
                c,
                <>
                  <TableCell>
                    <LevelDot level={c.level} />
                  </TableCell>
                  <ProcCell c={c} />
                  <TableCell className="truncate font-mono">{c.la}</TableCell>
                  <TableCell className="tnum font-mono">{c.lp}</TableCell>
                  <TableCell className="text-muted-foreground">{exposure(c)}</TableCell>
                  <TableCell className="text-muted-foreground">{c.proto}</TableCell>
                </>,
              ),
            )}
          </TableBody>
        </Table>
        {!lis.length && <p className="px-2 py-4 text-muted-foreground">No listeners match.</p>}
      </div>
    </div>
  )
}
