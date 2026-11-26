import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { useDialogs } from "@/components/confirm"
import { ApprovalDialog } from "@/features/analysis/ApprovalDialog"
import { ErrorNotice, JsonText, Loading, Muted, Tag } from "@/features/shared/kit"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { decideMcpPending, listMcpPending } from "@/lib/v1/api"
import { issueApproval, serverApprovalDraft } from "@/lib/v1/approvals"
import type { McpPending as Pending } from "@/lib/v1/types"
import { usePoll } from "./usePoll"

const DONE_TONE: Partial<Record<Pending["status"], "ok" | "high" | "med">> = { approved: "ok", consumed: "ok", denied: "high", expired: "med" }

function PendingCard({ p, onDecided }: { p: Pending; onDecided: () => void }) {
  const { confirm } = useDialogs()
  const [dialog, setDialog] = useState(false)
  const act = useAction()
  const req = p.approval_request

  const approve = async () => {
    if (req) {
      setDialog(true)
      return
    }
    const ok = await confirm({
      title: `Approve "${p.title}"?`,
      description: `${p.client_name} asked for this action. It will run once, the next time the client repeats the call within 5 minutes.`,
      action: "Approve",
      destructive: p.tier === "remediation",
    })
    if (!ok) return
    await act.run(async () => {
      await decideMcpPending(p.id, "approve")
      onDecided()
    })
  }

  return (
    <li className="grid gap-2 rounded-lg border bg-panel px-3 py-2.5">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="font-medium">{p.title}</span>
        <span className="font-mono text-[11px] text-muted-foreground">{p.tool}</span>
        {p.tier && <Tag tone={p.tier === "remediation" ? "high" : "med"}>{p.tier.replace("_", " ")}</Tag>}
        <span className="flex-1" />
        <span className="text-[11px] text-muted-foreground">
          from {p.client_name} · asked {fmtTime(p.created_at)}
          {p.expires_at && ` · waits until ${fmtTime(p.expires_at)}`}
        </span>
      </div>
      <div>
        <div className="mb-1 text-[11px] text-muted-foreground">What the client asked for (arguments)</div>
        <JsonText value={p.args} />
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" disabled={act.busy} onClick={approve}>
          {act.busy && <Spinner className="size-3.5" />}
          Approve
        </Button>
        <Button
          size="sm"
          variant="outline"
          disabled={act.busy}
          onClick={() =>
            act.run(async () => {
              await decideMcpPending(p.id, "deny")
              onDecided()
            })
          }
        >
          Deny
        </Button>
        <span className="text-[11px] text-muted-foreground">Approving lets the client run this one call. It must repeat the call itself.</span>
      </div>
      {act.error && <ErrorNotice error={act.error} />}
      {req && dialog && (
        <ApprovalDialog
          open
          onOpenChange={(o) => !o && setDialog(false)}
          title={`Approve "${p.title}"?`}
          description={`${p.client_name} wants to do the following. Sentinel issues an approval for exactly this request, valid for a short time and one use.`}
          acknowledge="I reviewed exactly what will be done and allow it once"
          confirmLabel="Approve"
          destructive={p.tier === "remediation"}
          onConfirm={async (c) => {
            const approval = await issueApproval(serverApprovalDraft(req), c)
            await decideMcpPending(p.id, "approve", approval.id)
            onDecided()
          }}
        >
          <div>
            <div className="mb-1 text-[11px] text-muted-foreground">Approval request prepared by Sentinel (sent exactly as shown)</div>
            <JsonText value={req} />
          </div>
        </ApprovalDialog>
      )}
    </li>
  )
}

/** Calls waiting for a person. An MCP client can never approve its own request; only this list can. */
export function McpPending() {
  const q = useV1Query("mcp-pending", (signal) => listMcpPending({ limit: 50, offset: 0 }, { signal }))
  usePoll(q.reload)
  if (q.loading && !q.data) return <Loading />
  if (q.error) return <ErrorNotice error={q.error} onRetry={q.reload} />
  const waiting = q.data?.items.filter((p) => p.status === "pending") ?? []
  const recent = q.data?.items.filter((p) => p.status !== "pending").slice(0, 10) ?? []
  return (
    <div className="grid gap-3">
      {waiting.length === 0 ? (
        <Muted>Nothing is waiting. Actions that change this PC, and VirusTotal lookups, appear here when a client asks for them.</Muted>
      ) : (
        <ul className="grid gap-2" aria-label="Waiting for approval">
          {waiting.map((p) => (
            <PendingCard key={p.id} p={p} onDecided={q.reload} />
          ))}
        </ul>
      )}
      {recent.length > 0 && (
        <details className="rounded-lg border px-3 py-2">
          <summary className="cursor-pointer text-xs font-medium">Recent decisions</summary>
          <ul className="mt-2 grid gap-1 text-xs">
            {recent.map((p) => (
              <li key={p.id} className="flex flex-wrap items-center gap-2">
                <Tag tone={DONE_TONE[p.status]}>{p.status}</Tag>
                <span className="font-mono">{p.tool}</span>
                <span className="text-muted-foreground">
                  {p.client_name} · {fmtTime(p.decided_at ?? p.created_at)}
                </span>
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  )
}
