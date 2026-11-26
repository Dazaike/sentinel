import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, PlainHead } from "@/components/common"
import { DL, H3, Muted, Tag } from "@/features/shared/kit"
import { fmtTime } from "@/lib/format"
import { MCP_PROFILE_LABEL, type McpStatus as Status } from "@/lib/v1/types"

function uptime(s: number | null) {
  if (s === null) return "-"
  const h = Math.floor(s / 3600)
  const m = Math.floor((s % 3600) / 60)
  return h ? `${h} h ${m} min` : m ? `${m} min ${s % 60} s` : `${s} s`
}

/** Live state of the MCP server: transports, connected clients and 24-hour counters. Refreshed by `McpSection`. */
export function McpStatus({ status }: { status: Status }) {
  const { stdio, http } = status.transports
  const { counts } = status
  return (
    <div className="grid gap-1">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <Tag tone={status.enabled ? "ok" : undefined}>{status.enabled ? "on" : "off"}</Tag>
        <span>
          External clients: <b className="font-medium">{MCP_PROFILE_LABEL[status.profile]}</b> · Sentinel agent: <b className="font-medium">{MCP_PROFILE_LABEL[status.agent_profile]}</b>
        </span>
        <span className="text-muted-foreground">
          MCP SDK {status.sdk.installed ? `installed${status.sdk.version ? ` (${status.sdk.version})` : ""}` : "not installed"}
        </span>
      </div>
      <dl className="my-1 grid grid-cols-2 gap-2 sm:grid-cols-4" aria-label="Last 24 hours">
        {(
          [
            ["Calls (24 h)", counts.calls_24h],
            ["Errors (24 h)", counts.errors_24h],
            ["Denied (24 h)", counts.denied_24h],
            ["Waiting for approval", counts.pending],
          ] as const
        ).map(([k, v]) => (
          <div key={k} className="rounded-md border bg-panel px-3 py-2">
            <dt className="text-[11px] text-muted-foreground">{k}</dt>
            <dd className="tnum font-mono text-sm">{v}</dd>
          </div>
        ))}
      </dl>
      <H3>Transports</H3>
      <DL
        labelWidth="w-32"
        rows={[
          ["stdio", stdio.seen ? `a client has connected${stdio.last_seen ? ` (last seen ${fmtTime(stdio.last_seen)})` : ""}` : "no client has connected yet. stdio servers are started by the client, one per client."],
          [
            "HTTP",
            http.running ? (
              <span>
                <Tag tone="ok">running</Tag> <span className="font-mono">{http.url}</span> · pid {http.pid ?? "?"} · up {uptime(http.uptime_s)}
              </span>
            ) : (
              <span>
                <Tag>{http.enabled ? "not running" : "off"}</Tag> {http.reason}
              </span>
            ),
          ],
        ]}
      />
      {status.startup_note && <p className="max-w-3xl text-[11px] text-muted-foreground">{status.startup_note}</p>}
      <H3>Connected clients (last 24 hours)</H3>
      {status.clients.length === 0 ? (
        <Muted>No MCP client has connected in the last 24 hours.</Muted>
      ) : (
        <div className="overflow-hidden rounded-lg border">
          <Table className="table-fixed">
            <TableHeader className={headerClass}>
              <TableRow className="hover:bg-transparent">
                <PlainHead>Client</PlainHead>
                <PlainHead className="w-20">Transport</PlainHead>
                <PlainHead className="w-16">Calls</PlainHead>
                <PlainHead className="w-40">First seen</PlainHead>
                <PlainHead className="w-40">Last seen</PlainHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {status.clients.map((c, i) => (
                <TableRow key={i} className="[&>td]:px-2 [&>td]:py-1.5">
                  <TableCell className="truncate" title={c.session_id ?? undefined}>
                    {c.name}
                    {c.version && <span className="text-muted-foreground"> {c.version}</span>}
                  </TableCell>
                  <TableCell className="font-mono">{c.transport}</TableCell>
                  <TableCell className="tnum font-mono">{c.calls}</TableCell>
                  <TableCell>{fmtTime(c.first_seen)}</TableCell>
                  <TableCell>{fmtTime(c.last_seen)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  )
}
