import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import { useDialogs } from "@/components/confirm"
import { CopyButton, ErrorNotice, Field, H3, Loading, Muted, Tag } from "@/features/shared/kit"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/features/shared/layout"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { getMcpConnection, rotateMcpToken, setSetting } from "@/lib/v1/api"
import type { McpConnection as Connection } from "@/lib/v1/types"

const MASK = "••••••••••••"

const CLIENTS = [
  { id: "omp", label: "OMP", steps: "Save the JSON as .omp/mcp.json in a project (or merge it into ~/.omp/agent/mcp.json for every project), then restart OMP in that project." },
  { id: "claude_code", label: "Claude Code", steps: "Run the command in a terminal once, or save the JSON as .mcp.json in a project. Check it with `claude mcp list`." },
  { id: "codex", label: "Codex", steps: "Add the TOML to ~/.codex/config.toml. For HTTP, set the SENTINEL_MCP_TOKEN environment variable to the token first." },
  { id: "generic", label: "Other", steps: "Use the stdio entry for clients that start MCP servers themselves, or the HTTP entry for clients that connect to a URL." },
] as const

function Snippets({ conn, reveal }: { conn: Connection; reveal: boolean }) {
  const token = conn.http.token
  return (
    <Tabs defaultValue="omp" className="flex flex-col rounded-lg border">
      <TabsList aria-label="MCP client">
        {CLIENTS.map((c) => (
          <TabsTrigger key={c.id} value={c.id}>
            {c.label}
          </TabsTrigger>
        ))}
      </TabsList>
      {CLIENTS.map((c) => (
        <TabsContent key={c.id} value={c.id} className="grid gap-3">
          <p className="max-w-3xl text-xs text-muted-foreground">{c.steps}</p>
          {conn.snippets[c.id].map((s) => (
            <div key={s.label} className="grid gap-1">
              <div className="flex flex-wrap items-center gap-2 text-xs font-medium">
                {s.label}
                <span className="font-normal text-muted-foreground">{s.target}</span>
                <CopyButton value={s.text} label={`Copy ${s.label}`} />
              </div>
              <pre className="max-h-64 overflow-auto rounded-md border bg-panel px-2.5 py-2 font-mono text-[11px] leading-normal whitespace-pre-wrap break-all">
                {token && !reveal ? s.text.replaceAll(token, MASK) : s.text}
              </pre>
              {s.note && <p className="text-[11px] text-muted-foreground">{s.note}</p>}
            </div>
          ))}
        </TabsContent>
      ))}
    </Tabs>
  )
}

/** HTTP transport switch, port and bearer token, plus copyable client configuration (built by the server). */
export function McpConnection() {
  const { confirm } = useDialogs()
  const q = useV1Query("mcp-connection", (signal) => getMcpConnection({ signal }))
  const act = useAction()
  const [port, setPort] = useState<string | null>(null)
  const [reveal, setReveal] = useState(false)
  if (q.loading && !q.data) return <Loading />
  if (q.error) return <ErrorNotice error={q.error} onRetry={q.reload} />
  const conn = q.data
  if (!conn) return null
  const { http } = conn
  const portText = port ?? String(http.port)
  const portNum = Number(portText)
  const portValid = Number.isInteger(portNum) && portNum >= 1024 && portNum <= 65535 && portNum !== conn.sentinel_port

  const write = (key: string, value: unknown) =>
    act.run(async () => {
      await setSetting(key, value)
      q.reload()
    })
  const rotate = async () => {
    if (
      !(await confirm({
        title: "Rotate the HTTP token?",
        description: "Every client using the current token is disconnected and must be given the new one. stdio clients are not affected.",
        action: "Rotate",
        destructive: true,
      }))
    )
      return
    await act.run(async () => {
      await rotateMcpToken()
      q.reload()
    })
  }

  return (
    <div className="grid gap-3">
      <p className="max-w-3xl text-xs text-muted-foreground">
        stdio needs no token: the client starts Sentinel's MCP script itself and talks to the running Sentinel on this PC. HTTP needs the bearer token below and only listens on 127.0.0.1.
      </p>
      <label className="flex items-center gap-3 text-[13px]">
        <Switch checked={http.enabled} disabled={act.busy} onCheckedChange={(v) => write("mcp.http_enabled", v)} />
        Enable the HTTP transport
        {act.busy && <Spinner className="size-3.5" />}
        <Tag tone={http.enabled ? "med" : "ok"}>{http.enabled ? "on" : "off"}</Tag>
      </label>
      <form
        className="flex flex-wrap items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          if (portValid) void write("mcp.http_port", portNum).then(() => setPort(null))
        }}
      >
        <Field label="HTTP port" hint={portValid ? undefined : `A whole number from 1024 to 65535, not Sentinel's own port (${conn.sentinel_port}).`} className="w-40">
          {(id) => <Input id={id} inputMode="numeric" value={portText} aria-invalid={!portValid} onChange={(e) => setPort(e.target.value)} />}
        </Field>
        <Button type="submit" size="sm" variant="outline" disabled={act.busy || !portValid || portNum === http.port}>
          Save port
        </Button>
        <span className="pb-1.5 font-mono text-[11px] text-muted-foreground">{http.url}</span>
      </form>
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="font-medium">HTTP bearer token</span>
        {http.token ? (
          <>
            <span className="font-mono break-all">{reveal ? http.token : MASK}</span>
            <CopyButton value={http.token} label="Copy token" />
            <Button size="sm" variant="outline" onClick={() => setReveal(!reveal)}>
              {reveal ? "Hide" : "Show"}
            </Button>
            <Button size="sm" variant="outline" disabled={act.busy} onClick={rotate}>
              Rotate
            </Button>
          </>
        ) : (
          <span className="text-muted-foreground">{http.reason ?? "No token yet."} The HTTP transport cannot run without one.</span>
        )}
      </div>
      {act.error && <ErrorNotice error={act.error} />}
      <H3 className="mt-2">Client configuration</H3>
      {conn.snippets.omp.length ? <Snippets conn={conn} reveal={reveal} /> : <Muted>No configuration is available.</Muted>}
    </div>
  )
}
