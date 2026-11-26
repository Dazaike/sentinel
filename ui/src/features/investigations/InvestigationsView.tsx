import { lazy, Suspense, useState } from "react"
import { RefreshIcon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PageTitle, PlainHead, rowClass } from "@/components/common"
import { SevBadge } from "@/components/sev"
import { ErrorNotice, Loading, Muted, nativeSelectClass, Pager, Tag, Unavailable } from "@/features/shared/kit"
import { ResizablePanel } from "@/features/shared/layout"
import { useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { listInvestigations } from "@/lib/v1/api"
import { INVESTIGATION_STATUSES, TARGET_TYPES } from "@/lib/v1/types"
import { STATUS_LABEL } from "./evidence"

const InvestigationDrawer = lazy(() => import("./InvestigationDrawer").then((m) => ({ default: m.InvestigationDrawer })))

const PAGE = 50

export function InvestigationsView({ selected, onSelect }: { selected: string | null; onSelect: (id: string | null) => void }) {
  const [status, setStatus] = useState("")
  const [type, setType] = useState("")
  const [offset, setOffset] = useState(0)
  const [width, setWidth] = useState(640)
  const list = useV1Query(`invs:${status}:${type}:${offset}`, (signal) =>
    listInvestigations({ status: status || undefined, target_type: type || undefined, limit: PAGE, offset }, { signal }),
  )
  const v1Down = list.error && (list.error.code === "v1_unavailable" || list.error.code === "feature_unavailable")

  return (
    <div className="relative flex h-full min-h-0">
      <div className="flex min-h-0 min-w-0 flex-1 flex-col">
        <div className="px-6 pt-5">
          <PageTitle title="Investigations">
            Each investigation is a snapshot of one process, connection or finding, plus the evidence gathered about it. Use Explain in the inspector to start one.
          </PageTitle>
        </div>
        <div className="flex flex-wrap items-center gap-3 border-b px-5 pb-3">
          <select
            aria-label="Filter by review state"
            className={nativeSelectClass}
            value={status}
            onChange={(e) => {
              setOffset(0)
              setStatus(e.target.value)
            }}
          >
            <option value="">All states</option>
            {INVESTIGATION_STATUSES.map((s) => (
              <option key={s} value={s}>
                {STATUS_LABEL[s]}
              </option>
            ))}
          </select>
          <select
            aria-label="Filter by target type"
            className={nativeSelectClass}
            value={type}
            onChange={(e) => {
              setOffset(0)
              setType(e.target.value)
            }}
          >
            <option value="">All targets</option>
            {TARGET_TYPES.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
          <Button variant="outline" size="sm" onClick={list.reload} aria-label="Reload list">
            <Icon icon={RefreshIcon} className="size-3" />
          </Button>
          {list.data?.page.total !== null && list.data && <span className="tnum font-mono text-[11px] text-muted-foreground">{list.data.page.total} total</span>}
        </div>
        <div className="min-h-0 flex-1 overflow-auto px-3 pb-8">
          {v1Down ? (
            <Unavailable title="Investigations are unavailable" reason={list.error!.message} />
          ) : list.error ? (
            <ErrorNotice error={list.error} onRetry={list.reload} className="mx-2" />
          ) : list.loading && !list.data ? (
            <div className="px-2">
              <Loading />
            </div>
          ) : (
            <>
              <Table className="table-fixed" containerClassName="overflow-visible">
                <TableHeader className={headerClass}>
                  <TableRow className="hover:bg-transparent">
                    <PlainHead className="w-16">Rules</PlainHead>
                    <PlainHead>Target</PlainHead>
                    <PlainHead className="w-24">Type</PlainHead>
                    <PlainHead className="w-24">State</PlainHead>
                    <PlainHead className="w-40">Created</PlainHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {list.data?.items.map((inv) => (
                    <TableRow
                      key={inv.id}
                      tabIndex={0}
                      aria-selected={selected === inv.id}
                      data-state={selected === inv.id ? "selected" : undefined}
                      className={rowClass + " outline-none focus-visible:bg-muted/50"}
                      onClick={() => onSelect(inv.id)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault()
                          onSelect(inv.id)
                        }
                      }}
                    >
                      <TableCell>
                        {inv.rule_severity.severity === "none" ? <SevBadge sev="ok" label="none" /> : <SevBadge sev={inv.rule_severity.severity} />}
                      </TableCell>
                      <TableCell className="truncate" title={inv.target.label}>
                        {inv.target.label}
                      </TableCell>
                      <TableCell className="text-muted-foreground">{inv.target.type}</TableCell>
                      <TableCell>
                        <Tag tone={inv.status === "closed" ? undefined : inv.status === "in_progress" ? "info" : undefined}>{STATUS_LABEL[inv.status]}</Tag>
                      </TableCell>
                      <TableCell className="text-muted-foreground">{fmtTime(inv.created_at)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              {list.data && !list.data.items.length && <Muted className="px-2">No investigations{status || type ? " match these filters" : " yet"}.</Muted>}
              {list.data && (
                <div className="px-2">
                  <Pager offset={offset} limit={PAGE} total={list.data.page.total} count={list.data.items.length} onOffset={setOffset} label="investigations" />
                </div>
              )}
            </>
          )}
        </div>
      </div>
      {selected && (
        <ResizablePanel width={width} onWidth={setWidth} label="Investigation">
          <Suspense fallback={<Loading label="Loading investigation…" />}>
            <InvestigationDrawer key={selected} id={selected} onClose={() => onSelect(null)} onChanged={list.reload} />
          </Suspense>
        </ResizablePanel>
      )}
    </div>
  )
}
