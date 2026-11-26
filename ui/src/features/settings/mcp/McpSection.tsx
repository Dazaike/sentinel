import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import { SectionTitle } from "@/components/common"
import { useDialogs } from "@/components/confirm"
import { CopyValue, ErrorNotice, Loading, Tag, Unavailable } from "@/features/shared/kit"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/features/shared/layout"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { getMcpStatus, getSettings, setSetting } from "@/lib/v1/api"
import { McpActivity } from "./McpActivity"
import { McpConnection } from "./McpConnection"
import { McpPending } from "./McpPending"
import { McpPermissions } from "./McpPermissions"
import { McpStatus } from "./McpStatus"
import { McpTest } from "./McpTest"
import { usePoll } from "./usePoll"

const ENABLED = "mcp.enabled"

/** Settings → MCP server: lets MCP clients (OMP, Claude Code, Codex, Sentinel's agent) use Sentinel's tools under a permission profile. */
export function McpSection() {
  const { confirm } = useDialogs()
  const settings = useV1Query("settings", (signal) => getSettings({ signal }))
  const status = useV1Query("mcp-status", (signal) => getMcpStatus({ signal }))
  usePoll(status.reload)
  const act = useAction()
  const [tab, setTab] = useState("status")
  const item = settings.data?.items.find((i) => i.key === ENABLED)
  const on = item?.value === true
  const pending = status.data?.counts.pending ?? 0

  const toggle = async (v: boolean) => {
    if (
      v &&
      !(await confirm({
        title: "Turn on the MCP server?",
        description:
          "Programs on this PC that speak MCP (OMP, Claude Code, Codex, Sentinel's own agent) will be able to use Sentinel's tools. The default profile is Read only: they can look but not change anything. Investigation and Remediation profiles are separate choices below, and remediation actions always need your approval. Text returned by tools can come from malware and may try to steer an AI agent; any local program can reach Sentinel, so this is a policy and audit layer, not a sandbox.",
        action: "Turn on",
      }))
    )
      return
    await act.run(async () => {
      await setSetting(ENABLED, v, settings.data!.revision)
      settings.reload()
      status.reload()
    })
  }

  if (settings.data && !item) return null // mcpgate package not installed in this build
  return (
    <section aria-labelledby="set-mcp">
      <SectionTitle className="mt-6">
        <span id="set-mcp">MCP server</span>
      </SectionTitle>
      <div className="grid gap-3">
        <div className="rounded-lg border bg-panel px-4 py-3">
          {settings.loading && !settings.data && <Loading />}
          {settings.error && <ErrorNotice error={settings.error} onRetry={settings.reload} />}
          {item && (
            <>
              <div className="flex flex-wrap items-center gap-3">
                <label className="flex items-center gap-3 text-[13px]">
                  <Switch checked={on} disabled={act.busy} onCheckedChange={toggle} aria-describedby="set-mcp-hint" />
                  Let MCP clients use Sentinel's tools
                  {act.busy && <Spinner className="size-3.5" />}
                  <Tag tone={on ? "med" : "ok"}>{on ? "on" : "off"}</Tag>
                </label>
                {pending > 0 && (
                  <Button size="sm" variant="outline" onClick={() => setTab("pending")}>
                    {pending} waiting for approval
                  </Button>
                )}
              </div>
              <p id="set-mcp-hint" className="mt-2 max-w-3xl text-xs text-muted-foreground">
                Off by default. This is also the kill switch: turning it off refuses every MCP call at once, including from clients that are already connected. Every call
                is recorded in the audit log.
              </p>
              {item.description && <p className="mt-1 text-[11px] text-muted-foreground">{item.description}</p>}
            </>
          )}
          {act.error && <ErrorNotice error={act.error} />}
        </div>
        {status.data && !status.data.sdk.installed && (
          <Unavailable
            title="The MCP SDK is not installed"
            reason={
              <>
                Sentinel works without it, but MCP clients cannot connect. Install it with <CopyValue value="pip install -r requirements-mcp.txt" /> from Sentinel's folder, then restart Sentinel.
              </>
            }
          />
        )}
        {status.error && <ErrorNotice error={status.error} onRetry={status.reload} />}
        {item && (
          <Tabs value={tab} onValueChange={setTab} className="flex flex-col rounded-lg border">
            <TabsList aria-label="MCP server">
              <TabsTrigger value="status">Status</TabsTrigger>
              <TabsTrigger value="permissions">Permissions</TabsTrigger>
              <TabsTrigger value="connect">Connect a client</TabsTrigger>
              <TabsTrigger value="activity">Activity</TabsTrigger>
              <TabsTrigger value="pending">Pending approvals{pending > 0 && ` (${pending})`}</TabsTrigger>
              <TabsTrigger value="test">Test</TabsTrigger>
            </TabsList>
            <TabsContent value="status">{status.data ? <McpStatus status={status.data} /> : <Loading />}</TabsContent>
            <TabsContent value="permissions">
              <McpPermissions />
            </TabsContent>
            <TabsContent value="connect">
              <McpConnection />
            </TabsContent>
            <TabsContent value="activity">
              <McpActivity />
            </TabsContent>
            <TabsContent value="pending">
              <McpPending />
            </TabsContent>
            <TabsContent value="test">
              <McpTest />
            </TabsContent>
          </Tabs>
        )}
      </div>
    </section>
  )
}
