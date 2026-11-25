import { Fragment, useState } from "react"
import { RefreshIcon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PageTitle, PlainHead } from "@/components/common"
import { CopyValue, ErrorNotice, JsonText, Loading, Muted, nativeSelectClass, Pager, Tag } from "@/features/shared/kit"
import { useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { listAudit } from "@/lib/v1/api"
import { AUDIT_CATEGORIES } from "@/lib/v1/types"

const PAGE = 50

/** Append-only audit log (approvals, rule changes, outbound requests, jobs, settings…), newest first. */
export function AuditView() {
  const [category, setCategory] = useState("")
  const [action, setAction] = useState("")
  const [applied, setApplied] = useState("")
  const [offset, setOffset] = useState(0)
  const [open, setOpen] = useState<string | null>(null)
  const r = useV1Query(`audit:${category}:${applied}:${offset}`, (signal) =>
    listAudit({ category: category || undefined, action: applied || undefined, limit: PAGE, offset }, { signal }),
  )
  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="px-6 pt-5">
        <PageTitle title="Audit log">Every approval, rule change, internet request, job and settings change is recorded here. Secrets are never logged.</PageTitle>
      </div>
      <form
        className="flex flex-wrap items-center gap-3 border-b px-5 pb-3"
        onSubmit={(e) => {
          e.preventDefault()
          setOffset(0)
          setApplied(action.trim())
        }}
      >
        <select
          aria-label="Category"
          className={nativeSelectClass}
          value={category}
          onChange={(e) => {
            setOffset(0)
            setCategory(e.target.value)
          }}
        >
          <option value="">All categories</option>
          {AUDIT_CATEGORIES.map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
        <Input aria-label="Exact action" placeholder="Exact action, e.g. job.submit" value={action} onChange={(e) => setAction(e.target.value)} className="w-56 font-mono" />
        <Button type="submit" variant="outline" size="sm">
          Filter
        </Button>
        <Button type="button" variant="outline" size="sm" aria-label="Reload audit log" onClick={r.reload}>
          <Icon icon={RefreshIcon} className="size-3" />
        </Button>
      </form>
      <div className="min-h-0 flex-1 overflow-auto px-3 pb-8">
        {r.error && <ErrorNotice error={r.error} onRetry={r.reload} className="mx-2" />}
        {r.loading && !r.data && (
          <div className="px-2">
            <Loading />
          </div>
        )}
        {r.data && (
          <>
            <Table className="table-fixed" containerClassName="overflow-visible">
              <TableHeader className={headerClass}>
                <TableRow className="hover:bg-transparent">
                  <PlainHead className="w-40">Time</PlainHead>
                  <PlainHead className="w-24">Category</PlainHead>
                  <PlainHead className="w-48">Action</PlainHead>
                  <PlainHead className="w-20">Outcome</PlainHead>
                  <PlainHead className="w-20">Actor</PlainHead>
                  <PlainHead>Target</PlainHead>
                  <PlainHead className="w-20">
                    <span className="sr-only">Details</span>
                  </PlainHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {r.data.items.map((a) => (
                  <Fragment key={a.id}>
                    <TableRow key={a.id} className="[&>td]:px-2 [&>td]:py-1.5">
                      <TableCell className="text-muted-foreground">{fmtTime(a.at)}</TableCell>
                      <TableCell>{a.category}</TableCell>
                      <TableCell className="truncate font-mono" title={a.action}>
                        {a.action}
                      </TableCell>
                      <TableCell>
                        <Tag tone={a.outcome === "ok" ? undefined : "med"}>{a.outcome}</Tag>
                      </TableCell>
                      <TableCell className="text-muted-foreground">{a.actor}</TableCell>
                      <TableCell className="truncate font-mono text-muted-foreground" title={a.target ?? undefined}>
                        {a.target ?? ""}
                      </TableCell>
                      <TableCell>
                        <Button variant="ghost" size="sm" aria-expanded={open === a.id} onClick={() => setOpen(open === a.id ? null : a.id)}>
                          {open === a.id ? "Hide" : "Details"}
                        </Button>
                      </TableCell>
                    </TableRow>
                    {open === a.id && (
                      <TableRow key={a.id + ":d"} className="hover:bg-transparent">
                        <TableCell colSpan={7} className="px-2 pb-3">
                          <div className="mb-1 flex flex-wrap gap-3 text-[11px] text-muted-foreground">
                            <CopyValue value={a.id} />
                            {a.request_id && <CopyValue value={a.request_id} />}
                          </div>
                          <JsonText value={a.details} />
                        </TableCell>
                      </TableRow>
                    )}
                  </Fragment>
                ))}
              </TableBody>
            </Table>
            {!r.data.items.length && <Muted className="px-2">No audit events match.</Muted>}
            <div className="px-2">
              <Pager offset={offset} limit={PAGE} total={r.data.page.total} count={r.data.items.length} onOffset={setOffset} label="events" />
            </div>
          </>
        )}
      </div>
    </div>
  )
}
