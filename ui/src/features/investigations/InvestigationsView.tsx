import { lazy, Suspense, useState } from "react"
import { Add01Icon, File01Icon, FolderOpenIcon, RefreshIcon, Search01Icon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PageTitle, PlainHead, rowClass } from "@/components/common"
import { SevBadge } from "@/components/sev"
import { ErrorNotice, Loading, Muted, nativeSelectClass, Pager, Tag, Unavailable } from "@/features/shared/kit"
import { ResizablePanel } from "@/features/shared/layout"
import { useAppNav } from "@/features/shared/nav"
import { useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { listInvestigations } from "@/lib/v1/api"
import { INVESTIGATION_STATUSES, TARGET_TYPES } from "@/lib/v1/types"
import { STATUS_LABEL } from "./evidence"
import { TARGET_HELP, TARGET_ICON, TARGET_LABEL } from "./triage"

const InvestigationDrawer = lazy(() => import("./InvestigationDrawer").then((m) => ({ default: m.InvestigationDrawer })))

const PAGE = 50

export function InvestigationsView({ selected, onSelect }: { selected: string | null; onSelect: (id: string | null) => void }) {
  const [status, setStatus] = useState("")
  const [type, setType] = useState("")
  const [offset, setOffset] = useState(0)
  const nav = useAppNav()
  const [width, setWidth] = useState(640)
  const list = useV1Query(`invs:${status}:${type}:${offset}`, (signal) =>
    listInvestigations({ status: status || undefined, target_type: type || undefined, limit: PAGE, offset }, { signal }),
  )
  const v1Down = list.error && (list.error.code === "v1_unavailable" || list.error.code === "feature_unavailable")

  return (
    <div className="relative flex h-full min-h-0">
      <div className="flex min-h-0 min-w-0 flex-1 flex-col">
        <div className="flex flex-wrap items-start gap-3 px-6 pt-5">
          <div className="min-w-0 flex-1">
            <PageTitle title="Investigations">
              An investigation collects everything Sentinel knows about one thing, so you can understand it. Start one by asking a question, scanning a folder or
              checking a file, or click Explain on any process, connection or scan result.
            </PageTitle>
          </div>
          <Button onClick={() => nav.newInvestigation()}>
            <Icon icon={Add01Icon} className="size-3.5" />
            New investigation
          </Button>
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
                {TARGET_LABEL[t]}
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
                      <TableCell className="text-muted-foreground" title={TARGET_HELP[inv.target.type]}>
                        <span className="flex items-center gap-1.5">
                          <Icon icon={TARGET_ICON[inv.target.type]} className="size-3.5" />
                          {TARGET_LABEL[inv.target.type]}
                        </span>
                      </TableCell>
                      <TableCell>
                        <Tag tone={inv.status === "closed" ? undefined : inv.status === "in_progress" ? "info" : undefined}>{STATUS_LABEL[inv.status]}</Tag>
                      </TableCell>
                      <TableCell className="text-muted-foreground">{fmtTime(inv.created_at)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              {list.data && !list.data.items.length && (status || type ? <Muted className="px-2">No investigations match these filters.</Muted> : <EmptyState />)}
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

function EmptyState() {
  const nav = useAppNav()
  const start = [
    { mode: "ask", icon: Search01Icon, title: "Ask about anything", text: "Type a question such as “Is chrome_update.exe safe?” or “What is connecting to 185.x.x.x?”. Sentinel looks through what it has and shows every match." },
    { mode: "folder", icon: FolderOpenIcon, title: "Scan a folder", text: "Pick a folder, for example Downloads. Sentinel fingerprints its programs and scripts, reads Windows programs without running them, and ranks what to look at first." },
    { mode: "file", icon: File01Icon, title: "Check a file", text: "Drop a program or script. Sentinel analyses it without running it, even if it is not running anywhere." },
  ] as const
  return (
    <div className="mx-2 mt-4 grid gap-3 rounded-xl border bg-muted/10 p-5">
      <div>
        <h2 className="text-sm font-medium">No investigations yet</h2>
        <p className="mt-1 max-w-prose text-xs text-muted-foreground">
          An investigation is a notebook page for one question about your PC. Sentinel gathers the evidence, keeps it with its source, and lets you ask the AI to
          explain it. Nothing you give it is ever run, and nothing is changed.
        </p>
      </div>
      <div className="grid gap-3 md:grid-cols-3">
        {start.map((s) => (
          <button
            key={s.mode}
            type="button"
            className="grid content-start gap-1.5 rounded-lg border bg-background p-3 text-left outline-none transition-colors hover:bg-muted/30 focus-visible:ring-2 focus-visible:ring-ring/40 motion-reduce:transition-none"
            onClick={() => nav.newInvestigation({ mode: s.mode })}
          >
            <Icon icon={s.icon} className="size-4 text-muted-foreground" />
            <span className="text-xs font-medium">{s.title}</span>
            <span className="text-[11px] text-muted-foreground">{s.text}</span>
          </button>
        ))}
      </div>
    </div>
  )
}
