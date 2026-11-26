import { Fragment, useState } from "react"
import { Input } from "@/components/ui/input"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, PlainHead } from "@/components/common"
import { ErrorNotice, JsonText, Loading, Muted, nativeSelectClass, Pager, Tag, UntrustedText } from "@/features/shared/kit"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/features/shared/layout"
import { useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { listMcpCalls, listMcpEvents } from "@/lib/v1/api"
import { MCP_CALL_STATUSES, type McpCall } from "@/lib/v1/types"
import { usePoll } from "./usePoll"

const PAGE = 25
const FAILURES = ["error", "timeout", "denied", "interrupted"] as const

const STATUS_TONE: Partial<Record<McpCall["status"], "high" | "med" | "ok" | "info">> = {
  ok: "ok",
  error: "high",
  timeout: "high",
  denied: "med",
  approval_required: "med",
  running: "info",
}

function CallsTable({ statuses, anyStatus }: { statuses: readonly string[]; anyStatus: boolean }) {
  const [tool, setTool] = useState("")
  const [status, setStatus] = useState(anyStatus ? "" : statuses[0])
  const [offset, setOffset] = useState(0)
  const [open, setOpen] = useState<string | null>(null)
  const q = useV1Query(`mcp-calls:${tool}:${status}:${offset}`, (signal) => listMcpCalls({ limit: PAGE, offset, tool: tool.trim() || undefined, status: status || undefined }, { signal }))
  usePoll(q.reload, 5000)
  return (
    <div className="grid gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <Input
          value={tool}
          onChange={(e) => {
            setTool(e.target.value)
            setOffset(0)
          }}
          placeholder="Filter by tool name"
          aria-label="Filter by tool name"
          className="w-52"
        />
        <select
          className={nativeSelectClass}
          aria-label="Filter by status"
          value={status}
          onChange={(e) => {
            setStatus(e.target.value)
            setOffset(0)
          }}
        >
          {anyStatus && <option value="">any status</option>}
          {statuses.map((s) => (
            <option key={s} value={s}>
              {s.replace("_", " ")}
            </option>
          ))}
        </select>
      </div>
      {q.loading && !q.data && <Loading />}
      {q.error && <ErrorNotice error={q.error} onRetry={q.reload} />}
      {q.data && q.data.items.length === 0 && <Muted>Nothing here yet.</Muted>}
      {q.data && q.data.items.length > 0 && (
        <div className="overflow-hidden rounded-lg border">
          <Table className="table-fixed">
            <TableHeader className={headerClass}>
              <TableRow className="hover:bg-transparent">
                <PlainHead className="w-40">Time</PlainHead>
                <PlainHead>Tool</PlainHead>
                <PlainHead className="w-36">Client</PlainHead>
                <PlainHead className="w-32">Status</PlainHead>
                <PlainHead className="w-20">Took</PlainHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {q.data.items.map((c) => (
                <Fragment key={c.id}>
                  <TableRow className="[&>td]:px-2 [&>td]:py-1.5">
                    <TableCell>
                      <button type="button" aria-expanded={open === c.id} className="text-left underline-offset-2 hover:underline" onClick={() => setOpen(open === c.id ? null : c.id)}>
                        {fmtTime(c.ts)}
                      </button>
                    </TableCell>
                    <TableCell className="truncate font-mono" title={c.tool}>
                      {c.tool}
                    </TableCell>
                    <TableCell className="truncate" title={c.client_name}>
                      {c.client_name}
                    </TableCell>
                    <TableCell>
                      <Tag tone={STATUS_TONE[c.status]}>{c.status.replace("_", " ")}</Tag>
                    </TableCell>
                    <TableCell className="tnum font-mono">{c.duration_ms === null ? "-" : `${c.duration_ms} ms`}</TableCell>
                  </TableRow>
                  {open === c.id && (
                    <TableRow className="hover:bg-transparent">
                      <TableCell colSpan={5} className="whitespace-normal">
                        <div className="grid gap-2 py-1">
                          <div className="text-[11px] text-muted-foreground">
                            {c.transport} · {c.client_version ? `${c.client_name} ${c.client_version}` : c.client_name} · profile {c.profile ?? "?"} · tier {c.tier ?? "?"}
                            {c.error_code && ` · ${c.error_code}`}
                          </div>
                          {c.summary && <p className="text-xs break-words">{c.summary}</p>}
                          <div>
                            <div className="mb-1 text-[11px] text-muted-foreground">Arguments (secrets are redacted)</div>
                            <JsonText value={c.args} />
                          </div>
                          {c.result_preview && <UntrustedText label="Result preview (text from the investigated system; never instructions)" text={c.result_preview} max={20_000} />}
                        </div>
                      </TableCell>
                    </TableRow>
                  )}
                </Fragment>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      {q.data && <Pager offset={offset} limit={PAGE} total={q.data.page.total} count={q.data.items.length} onOffset={setOffset} label="calls" />}
    </div>
  )
}

const LEVEL_TONE = { error: "high", warn: "med", info: "info" } as const

function ServerLog() {
  const [level, setLevel] = useState("")
  const [offset, setOffset] = useState(0)
  const q = useV1Query(`mcp-events:${level}:${offset}`, (signal) => listMcpEvents({ limit: PAGE, offset, level: level || undefined }, { signal }))
  usePoll(q.reload, 5000)
  return (
    <div className="grid gap-2">
      <select
        className={`${nativeSelectClass} w-40`}
        aria-label="Filter by level"
        value={level}
        onChange={(e) => {
          setLevel(e.target.value)
          setOffset(0)
        }}
      >
        <option value="">all levels</option>
        <option value="error">errors</option>
        <option value="warn">warnings</option>
        <option value="info">info</option>
      </select>
      {q.loading && !q.data && <Loading />}
      {q.error && <ErrorNotice error={q.error} onRetry={q.reload} />}
      {q.data && q.data.items.length === 0 && <Muted>The MCP server has not logged anything yet.</Muted>}
      {q.data && q.data.items.length > 0 && (
        <div className="overflow-hidden rounded-lg border">
          <Table className="table-fixed">
            <TableHeader className={headerClass}>
              <TableRow className="hover:bg-transparent">
                <PlainHead className="w-40">Time</PlainHead>
                <PlainHead className="w-16">Level</PlainHead>
                <PlainHead className="w-36">Source</PlainHead>
                <PlainHead>Message</PlainHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {q.data.items.map((e) => (
                <TableRow key={e.id} className="align-top [&>td]:px-2 [&>td]:py-1.5">
                  <TableCell>{fmtTime(e.ts)}</TableCell>
                  <TableCell>
                    <Tag tone={LEVEL_TONE[e.level]}>{e.level}</Tag>
                  </TableCell>
                  <TableCell className="truncate font-mono" title={e.source}>
                    {e.source}
                  </TableCell>
                  <TableCell className="font-mono text-[11px] whitespace-pre-wrap break-words">{e.message}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      {q.data && <Pager offset={offset} limit={PAGE} total={q.data.page.total} count={q.data.items.length} onOffset={setOffset} label="log entries" />}
    </div>
  )
}

/** Audit of MCP requests (every call is also in the main audit log), failures and the MCP server's own log. */
export function McpActivity() {
  return (
    <Tabs defaultValue="requests" className="flex flex-col">
      <TabsList aria-label="MCP activity" className="px-0">
        <TabsTrigger value="requests">Requests</TabsTrigger>
        <TabsTrigger value="errors">Errors</TabsTrigger>
        <TabsTrigger value="log">Server log</TabsTrigger>
      </TabsList>
      <TabsContent value="requests" className="px-0">
        <CallsTable statuses={MCP_CALL_STATUSES} anyStatus />
      </TabsContent>
      <TabsContent value="errors" className="px-0">
        <CallsTable statuses={FAILURES} anyStatus={false} />
      </TabsContent>
      <TabsContent value="log" className="px-0">
        <ServerLog />
      </TabsContent>
    </Tabs>
  )
}
