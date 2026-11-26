/**
 * Sandbox session detail, events and report (docs/api/sandbox.md). Shared by the Sandbox lab and the investigation
 * Behavior tab. Event fields come from the sandboxed sample's environment and are rendered as plain text only.
 * Nothing here claims VM-grade isolation: Sandboxie shares the host kernel, and every report keeps "quiet is not clean".
 */
import { useState } from "react"
import { PlayIcon, StopIcon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PlainHead } from "@/components/common"
import { useDialogs } from "@/components/confirm"
import { ApprovalDialog } from "@/features/analysis/ApprovalDialog"
import { CopyValue, DL, ErrorNotice, H3, JsonText, Limitations, Loading, Muted, Tag } from "@/features/shared/kit"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/features/shared/layout"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { getSandboxReport, getSandboxSession, listSandboxEvents, reconcileSandboxSession, stopSandboxSession } from "@/lib/v1/api"
import { cleanupSandboxSession, draftSandboxCleanup, draftSandboxStart, issueApproval, startSandboxSession } from "@/lib/v1/approvals"
import type { SandboxGap, SandboxReport, SandboxSession, SandboxStatus, SessionState } from "@/lib/v1/types"
import { CLEANABLE, sandboxStartGate, STOPPABLE } from "./gate"

export const QUIET_NOT_CLEAN = "Quiet ≠ clean: few or no observed events never means the file is safe. Missing telemetry, gaps and evasive samples hide behavior."

const STATE_TONE: Partial<Record<SessionState, "ok" | "med" | "high" | "info">> = {
  running: "info",
  starting: "info",
  stopping: "info",
  blocked: "med",
  failed: "high",
  interrupted: "high",
  timed_out: "med",
  cleanup_pending: "info",
}

export function SessionStateTag({ state }: { state: string }) {
  return <Tag tone={STATE_TONE[state as SessionState]}>{state.replace(/_/g, " ")}</Tag>
}

const COVERAGE_TONE: Record<string, "ok" | "med" | "high" | undefined> = { observed: "ok", partial: "med", none: "high" }

/** Telemetry coverage per category; anything but "observed" is a blind spot. */
export function CoverageGrid({ coverage }: { coverage: Record<string, string> }) {
  const entries = Object.entries(coverage)
  if (!entries.length) return <Muted>No coverage reported.</Muted>
  return (
    <ul aria-label="Telemetry coverage" className="flex flex-wrap gap-1.5 text-[11px]">
      {entries.map(([k, v]) => (
        <li key={k} className="flex items-center gap-1">
          <span className="text-muted-foreground">{k}</span>
          <Tag tone={COVERAGE_TONE[v]}>{v}</Tag>
        </li>
      ))}
    </ul>
  )
}

export function GapList({ gaps }: { gaps: SandboxGap[] }) {
  if (!gaps.length) return <Muted>No telemetry gaps recorded.</Muted>
  return (
    <ul aria-label="Coverage gaps" className="grid gap-1 text-xs">
      {gaps.map((g, i) => (
        <li key={g.id ?? i} className="rounded-md border border-med/30 px-2.5 py-1.5">
          <span className="font-medium">{g.category}</span> · {g.reason.replace(/_/g, " ")}
          {g.lost_count !== null && ` · ${g.lost_count} lost`}
          {(g.from || g.to) && <span className="text-muted-foreground"> · {fmtTime(g.from)} – {fmtTime(g.to)}</span>}
          {g.detail && <div className="text-muted-foreground">{g.detail}</div>}
        </li>
      ))}
    </ul>
  )
}

/** Behavioral report: observations only, no verdict; "quiet" never reads as "clean". */
export function ReportView({ report: r }: { report: SandboxReport }) {
  const cats = Object.entries(r.summary.by_category)
  return (
    <article aria-label="Sandbox report" className="grid gap-2 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <Tag tone={r.final ? undefined : "info"}>{r.final ? "final" : "provisional"}</Tag>
        <span>{r.executed ? "The sample ran in the session." : "The sample was never executed in this session."}</span>
        <span className="text-muted-foreground">generated {fmtTime(r.generated_at)}</span>
      </div>
      <p className="rounded-md border border-med/40 bg-med/6 px-2.5 py-1.5 text-med">{QUIET_NOT_CLEAN}</p>
      <p>{r.interpretation}</p>
      {!r.observation.complete && r.observation.warning && <p className="text-med">{r.observation.warning}</p>}
      {r.warnings.length > 0 && (
        <ul className="list-disc pl-5 text-muted-foreground">
          {r.warnings.map((w, i) => (
            <li key={i}>{w}</li>
          ))}
        </ul>
      )}
      <DL
        rows={[
          ["State", r.state.replace(/_/g, " ")],
          ["Network policy", r.network_policy],
          ["Window", r.window ? `${fmtTime(r.window.started_at)} – ${fmtTime(r.window.ended_at)}${r.window.duration_s !== null ? ` (${r.window.duration_s} s)` : ""}` : "not started"],
          ["Events", r.summary.events_total === null ? "unknown" : String(r.summary.events_total)],
          ["Risk", `${r.risk.level}${r.risk.level === "unknown" ? " (never reported as low or clean)" : ""}`],
          ["Simulated internet", r.simulated_internet ? (r.simulated_internet.available ? "available" : `unavailable: ${r.simulated_internet.reason ?? ""}`) : "not reported"],
        ]}
      />
      {r.risk.factors.length > 0 && (
        <ul className="list-disc pl-5">
          {r.risk.factors.map((f, i) => (
            <li key={i}>{f.text}</li>
          ))}
        </ul>
      )}
      {cats.length > 0 && (
        <Table>
          <TableHeader className={headerClass}>
            <TableRow>
              <PlainHead>Category</PlainHead>
              <PlainHead className="text-right">Successful</PlainHead>
              <PlainHead className="text-right">Blocked</PlainHead>
              <PlainHead className="text-right">Missing</PlainHead>
              <PlainHead className="text-right">Inferred</PlainHead>
              <PlainHead>Coverage</PlainHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {cats.map(([k, v]) => (
              <TableRow key={k} className="tnum [&>td]:px-2 [&>td]:py-1">
                <TableCell>{k}</TableCell>
                <TableCell className="text-right">{v.successful ?? 0}</TableCell>
                <TableCell className="text-right">{v.blocked ?? 0}</TableCell>
                <TableCell className="text-right">{v.missing ?? 0}</TableCell>
                <TableCell className="text-right">{v.inferred ?? 0}</TableCell>
                <TableCell>
                  <Tag tone={COVERAGE_TONE[r.coverage[k] ?? "none"]}>{r.coverage[k] ?? "none"}</Tag>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {r.highlights.length > 0 && (
        <>
          <H3>Highlights</H3>
          <ul className="grid gap-1">
            {r.highlights.map((h, i) => (
              <li key={i}>
                {h.summary}
                {h.values.length > 0 && <div className="font-mono text-[11px] break-all text-muted-foreground">{h.values.map((v) => `${v.value} ×${v.count}`).join(" · ")}</div>}
              </li>
            ))}
          </ul>
        </>
      )}
      <H3>Coverage gaps</H3>
      <GapList gaps={r.gaps} />
      <H3>Escalation</H3>
      <p>{r.escalation.recommended ? r.escalation.recommendation || "Escalation recommended." : "Not recommended by the report."}</p>
      {r.escalation.reasons.length > 0 && (
        <ul className="list-disc pl-5 text-muted-foreground">
          {r.escalation.reasons.map((x, i) => (
            <li key={i}>{x}</li>
          ))}
        </ul>
      )}
      <Limitations items={r.limitations} />
    </article>
  )
}

const targetText = (t: Record<string, unknown>) =>
  Object.entries(t)
    .map(([k, v]) => `${k}: ${typeof v === "string" ? v : JSON.stringify(v)}`)
    .join(" · ")

const PAGE = 50

/** Events with the server's `after` cursor; pages are remembered so Previous works. */
export function EventsList({ sessionId }: { sessionId: string }) {
  const [cursors, setCursors] = useState<number[]>([0])
  const after = cursors[cursors.length - 1]
  const r = useV1Query(`sbe:${sessionId}:${after}`, (signal) => listSandboxEvents(sessionId, { after, limit: PAGE }, { signal }))
  const d = r.data
  return (
    <div className="grid gap-2 text-xs">
      {r.error && <ErrorNotice error={r.error} onRetry={r.reload} />}
      {r.loading && !d && <Loading label="Loading events…" />}
      {d && (
        <>
          <CoverageGrid coverage={d.coverage} />
          <GapList gaps={d.gaps} />
          <p className="text-[11px] text-muted-foreground">Event fields come from inside the sandbox and are untrusted text.</p>
          {d.items.length ? (
            <Table>
              <TableHeader className={headerClass}>
                <TableRow>
                  <PlainHead className="text-right">#</PlainHead>
                  <PlainHead>Time</PlainHead>
                  <PlainHead>Kind</PlainHead>
                  <PlainHead>Status</PlainHead>
                  <PlainHead>Process</PlainHead>
                  <PlainHead>Target</PlainHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {d.items.map((e) => (
                  <TableRow key={e.id} className="align-top [&>td]:px-2 [&>td]:py-1">
                    <TableCell className="tnum text-right">{e.seq}</TableCell>
                    <TableCell className="whitespace-nowrap">
                      {fmtTime(e.at ?? e.collected_at)}
                      <div className="text-[10px] text-muted-foreground">{e.at_quality}</div>
                    </TableCell>
                    <TableCell className="font-mono">{e.kind}</TableCell>
                    <TableCell>{e.status}</TableCell>
                    <TableCell className="font-mono break-all">{e.process ? targetText(e.process) : ""}</TableCell>
                    <TableCell className="font-mono break-all">
                      {targetText(e.target)}
                      {e.detail && <div className="text-muted-foreground">{e.detail}</div>}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          ) : (
            <Muted>No events recorded{d.terminal ? "." : " yet."} No events is not evidence of safety.</Muted>
          )}
          <nav aria-label="Pages of events" className="flex items-center gap-2">
            <Button variant="outline" size="sm" disabled={cursors.length < 2} onClick={() => setCursors((c) => c.slice(0, -1))}>
              Previous
            </Button>
            <span className="tnum font-mono text-muted-foreground">
              {d.items.length ? `${d.items[0].seq}–${d.items[d.items.length - 1].seq}` : "0"}
              {d.page.total !== null && ` of ${d.page.total}`}
            </span>
            <Button variant="outline" size="sm" disabled={d.items.length < PAGE || d.next_after <= after} onClick={() => setCursors((c) => [...c, d.next_after])}>
              Next
            </Button>
          </nav>
          <Limitations items={d.limitations} />
        </>
      )}
    </div>
  )
}

export function ReportPanel({ sessionId }: { sessionId: string }) {
  const r = useV1Query(`sbr:${sessionId}`, (signal) => getSandboxReport(sessionId, { signal }))
  if (r.error) return <ErrorNotice error={r.error} onRetry={r.reload} />
  if (!r.data) return <Loading label="Loading report…" />
  return <ReportView report={r.data.report} />
}

/** Approved cleanup of one session: finalizes the report, then removes that session's box contents and staged copy. */
export function CleanupDialog({ sessionId, open, onOpenChange, onDone }: { sessionId: string; open: boolean; onOpenChange: (o: boolean) => void; onDone: () => void }) {
  const [preserve, setPreserve] = useState(true)
  return (
    <ApprovalDialog
      open={open}
      onOpenChange={onOpenChange}
      title="Clean up this sandbox run?"
      description="Saves the final report, then deletes the box contents and the staged copy of the file. Requires a single-use sandbox.cleanup approval."
      acknowledge="I want to clean up this run only."
      confirmLabel="Approve and clean up"
      destructive
      onConfirm={async (c) => {
        const approval = await issueApproval(draftSandboxCleanup(sessionId, preserve), c)
        await cleanupSandboxSession(sessionId, { preserveEvents: preserve, approval, confirmation: c })
        onDone()
      }}
    >
      <label className="flex items-start gap-2 text-xs">
        <Checkbox checked={preserve} onCheckedChange={(v) => setPreserve(v === true)} className="mt-0.5" />
        <span>Keep the recorded events (recommended)</span>
      </label>
      <details>
        <summary className="cursor-pointer text-[11px] text-muted-foreground">Approval request (sent exactly as shown)</summary>
        <JsonText value={{ ...draftSandboxCleanup(sessionId, preserve), confirm: true }} className="mt-1" />
      </details>
    </ApprovalDialog>
  )
}

function SessionControls({ s, status, onChanged }: { s: SandboxSession; status: SandboxStatus | null; onChanged: () => void }) {
  const { confirm } = useDialogs()
  const act = useAction()
  const [cleanupOpen, setCleanupOpen] = useState(false)
  const [startOpen, setStartOpen] = useState(false)
  const gate = sandboxStartGate(status, s)
  return (
    <div className="grid gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <Button disabled={!gate.enabled || act.busy} onClick={() => setStartOpen(true)} aria-describedby={gate.enabled ? undefined : `start-why-${s.id}`}>
          <Icon icon={PlayIcon} className="size-3.5" />
          Start
        </Button>
        <Button
          variant="outline"
          disabled={!STOPPABLE[s.state] || act.busy}
          onClick={async () => {
            const ok = await confirm({
              title: "Stop this sandbox session?",
              description: "Stop affects only this session's dedicated sandbox instance, never other processes on this PC.",
              action: "Stop session",
            })
            if (ok)
              await act.run(async () => {
                await stopSandboxSession(s.id)
                onChanged()
              })
          }}
        >
          <Icon icon={StopIcon} className="size-3.5" />
          Stop session
        </Button>
        {s.state === "interrupted" && s.requires_reconciliation && (
          <Button
            variant="outline"
            disabled={act.busy}
            onClick={() =>
              act.run(async () => {
                await reconcileSandboxSession(s.id)
                onChanged()
              })
            }
          >
            Reconcile
          </Button>
        )}
        <Button variant="outline" disabled={!CLEANABLE[s.state] || act.busy} onClick={() => setCleanupOpen(true)}>
          Clean up…
        </Button>
      </div>
      {!gate.enabled && (
        <p id={`start-why-${s.id}`} className="text-[11px] text-med">
          Start is unavailable: {gate.reason}
        </p>
      )}
      {act.error && <ErrorNotice error={act.error} />}
      <CleanupDialog sessionId={s.id} open={cleanupOpen} onOpenChange={setCleanupOpen} onDone={onChanged} />
      {gate.enabled && (
        <ApprovalDialog
          open={startOpen}
          onOpenChange={setStartOpen}
          title="Start this sandbox session?"
          description={`The server re-runs every preflight check first. The session stops itself after ${s.duration_s} s; network stays off.`}
          acknowledge="I reviewed the session and want to start it."
          confirmLabel="Approve and start"
          onConfirm={async (c) => {
            const approval = await issueApproval(draftSandboxStart(s), c)
            await startSandboxSession(s.id, { approval, confirmation: c })
            onChanged()
          }}
        >
          <JsonText value={{ ...draftSandboxStart(s), confirm: true }} />
        </ApprovalDialog>
      )}
    </div>
  )
}

export function SessionDetail({ sessionId, status, onChanged }: { sessionId: string; status: SandboxStatus | null; onChanged?: () => void }) {
  const r = useV1Query(`sbx:${sessionId}`, (signal) => getSandboxSession(sessionId, { signal }))
  const s = r.data
  const changed = () => {
    r.reload()
    onChanged?.()
  }
  return (
    <section aria-label="Sandbox session" className="grid gap-2 rounded-lg border px-3 py-2.5 text-xs">
      {r.error && <ErrorNotice error={r.error} onRetry={r.reload} />}
      {r.loading && !s && <Loading />}
      {s && (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <CopyValue value={s.id} />
            <SessionStateTag state={s.state} />
            {s.state_reason && <span className="text-muted-foreground">{s.state_reason.replace(/_/g, " ")}</span>}
          </div>
          <SessionControls s={s} status={status} onChanged={changed} />
          <DL
            rows={[
              ["Backend", s.backend_id],
              ["Artifact", <CopyValue key="a" value={s.artifact_sha256} />],
              ["Duration", `${s.duration_s} s, then ${s.timeout_behavior.replace(/_/g, " ")}`],
              ["Network", s.network],
              ["Created", fmtTime(s.created_at)],
              ["Started", s.started_at ? fmtTime(s.started_at) : "never"],
              ["Ended", s.ended_at ? fmtTime(s.ended_at) : "not ended"],
              ["Telemetry", `${s.telemetry.events} events · ${s.telemetry.gaps} gaps`],
              ["Investigation", s.investigation_id ?? "none"],
            ]}
          />
          {s.blockers.length > 0 && (
            <>
              <H3>Blockers</H3>
              <ul className="list-disc pl-5 text-muted-foreground">
                {s.blockers.map((b, i) => (
                  <li key={i}>{b}</li>
                ))}
              </ul>
            </>
          )}
          <Limitations items={s.limitations} />
          {s.transitions.length > 0 && (
            <details>
              <summary className="cursor-pointer text-muted-foreground">State history ({s.transitions.length})</summary>
              <ol className="mt-1 grid gap-0.5">
                {s.transitions.map((t, i) => (
                  <li key={i}>
                    {fmtTime(t.at)} · {t.from ?? "new"} → {t.to}
                    {t.reason && ` (${t.reason.replace(/_/g, " ")})`} · {t.actor}
                  </li>
                ))}
              </ol>
            </details>
          )}
          <Tabs defaultValue="report" className="flex flex-col rounded-lg border">
            <TabsList aria-label="Session data">
              <TabsTrigger value="report">Report</TabsTrigger>
              <TabsTrigger value="events">Events</TabsTrigger>
            </TabsList>
            <TabsContent value="report">
              <ReportPanel key={s.updated_at} sessionId={s.id} />
            </TabsContent>
            <TabsContent value="events">
              <EventsList key={s.updated_at} sessionId={s.id} />
            </TabsContent>
          </Tabs>
        </>
      )}
    </section>
  )
}
