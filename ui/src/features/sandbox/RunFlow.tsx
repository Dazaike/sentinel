/**
 * The three-step run flow of the Sandbox lab: 1 choose a file, 2 check and run, 3 results in plain language.
 * The file is never run from here directly: "Run in sandbox" creates a preflight and a session, then asks for the
 * single-use `sandbox.start` approval; the server re-checks everything and runs a staged copy with the network off.
 */
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react"
import { Alert02Icon, CheckmarkCircle02Icon, CloudUploadIcon, File01Icon, PlayIcon, StopIcon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { useDialogs } from "@/components/confirm"
import { Icon } from "@/components/common"
import { ApprovalDialog } from "@/features/analysis/ApprovalDialog"
import { CopyValue, ErrorNotice, H3, JsonText, Loading, Muted, nativeSelectClass, Tag } from "@/features/shared/kit"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/features/shared/layout"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import {
  createPreflight,
  createSandboxSession,
  getArtifact,
  getSandboxReport,
  getSandboxSession,
  listArtifacts,
  listSandboxEvents,
  reconcileSandboxSession,
  registerArtifact,
  stopSandboxSession,
  uploadArtifact,
} from "@/lib/v1/api"
import { draftSandboxStart, issueApproval, startSandboxSession } from "@/lib/v1/approvals"
import type { Artifact, SandboxCheck, SandboxEvent, SandboxSession, SandboxStatus } from "@/lib/v1/types"
import { CLEANABLE } from "./gate"
import { DURATION_PRESETS, fmtDuration, summarizeRun, type PlainRun } from "./plain"
import { CleanupDialog, EventsList, ReportPanel, SessionStateTag } from "./session"
import { FADE_IN, FixButton, type SandboxFixes } from "./setup"

const ACTIVE: Record<string, true | undefined> = { starting: true, running: true, stopping: true }
const ENDED: Record<string, true | undefined> = { stopped: true, timed_out: true, failed: true, interrupted: true, blocked: true, cleanup_pending: true, cleaned: true }
const POLL_MS = 2000

const STATE_TEXT: Record<string, string> = {
  prepared: "Getting ready",
  awaiting_approval: "Waiting for your OK",
  starting: "Starting…",
  running: "Running in the sandbox",
  stopping: "Stopping…",
  stopped: "Finished",
  timed_out: "Finished (time limit reached)",
  failed: "Failed to start",
  interrupted: "Interrupted (Sentinel was restarted)",
  blocked: "Blocked before it ran",
  cleanup_pending: "Cleaning up…",
  cleaned: "Cleaned up",
}

const fmtSize = (n: number) => (n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`)

/** Refresh `reload` every `ms` while `active` and the tab is visible. */
function usePolling(reload: () => void, active: boolean, ms = POLL_MS) {
  useEffect(() => {
    if (!active) return
    const t = setInterval(() => {
      if (!document.hidden) reload()
    }, ms)
    return () => clearInterval(t)
  }, [reload, active, ms])
}

function useNow(active: boolean) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (!active) return
    const t = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(t)
  }, [active])
  return now
}

function StepSection({ n, title, state, summary, children }: { n: number; title: string; state: "active" | "done" | "todo"; summary?: ReactNode; children?: ReactNode }) {
  return (
    <section aria-label={`Step ${n}: ${title}`} className={`grid gap-2 rounded-lg border px-3 py-2.5 text-xs ${FADE_IN} ${state === "todo" ? "opacity-60" : ""}`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className={`flex size-5 items-center justify-center rounded-full text-[11px] font-medium ${state === "done" ? "bg-ok/15 text-ok" : "bg-muted"}`}>
          {state === "done" ? <Icon icon={CheckmarkCircle02Icon} className="size-3.5" /> : n}
        </span>
        <h2 className="text-sm font-medium">{title}</h2>
        {summary && <span className="text-muted-foreground">{summary}</span>}
      </div>
      {children}
    </section>
  )
}

// ------------------------------------------------------------------------------------------------ step 1: choose a file

function FileChip({ file, onChange }: { file: Artifact; onChange: () => void }) {
  return (
    <div className="flex flex-wrap items-center gap-2 rounded-md border bg-muted/30 px-2.5 py-2">
      <Icon icon={File01Icon} className="size-4 text-muted-foreground" />
      <span className="font-medium break-all">{file.display_name}</span>
      <span className="text-muted-foreground">{fmtSize(file.size)}</span>
      <span className="font-mono text-[11px] text-muted-foreground" title={file.sha256}>
        {file.sha256.slice(0, 12)}…
      </span>
      {file.status !== "valid" && <Tag tone="high">changed on disk</Tag>}
      <Button variant="outline" size="sm" className="ml-auto" onClick={onChange}>
        Choose another file
      </Button>
    </div>
  )
}

function ChooseFile({ onPick }: { onPick: (a: Artifact) => void }) {
  const [over, setOver] = useState(false)
  const [path, setPath] = useState("")
  const input = useRef<HTMLInputElement>(null)
  const act = useAction()
  const known = useV1Query("sbx-known-files", (signal) => listArtifacts({ limit: 50 }, { signal }))
  const upload = (f: File | undefined) => f && void act.run(async () => onPick(await uploadArtifact(f)))
  return (
    <div className="grid gap-3">
      <div
        role="button"
        tabIndex={0}
        aria-label="Drop a file here, or press Enter to pick one"
        onClick={() => input.current?.click()}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault()
            input.current?.click()
          }
        }}
        onDragOver={(e) => {
          e.preventDefault()
          setOver(true)
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault()
          setOver(false)
          upload(e.dataTransfer.files[0])
        }}
        className={`flex cursor-pointer flex-col items-center gap-1 rounded-lg border border-dashed px-4 py-6 text-center transition-colors motion-reduce:transition-none ${over ? "border-primary bg-primary/5" : "hover:bg-muted/40"}`}
      >
        <Icon icon={CloudUploadIcon} className="size-6 text-muted-foreground" />
        <span className="font-medium">{act.busy ? "Copying the file into Sentinel…" : "Drop a file here, or click to pick one"}</span>
        <span className="text-[11px] text-muted-foreground">Sentinel keeps a copy in its own folder. The original is never run.</span>
        <input
          ref={input}
          type="file"
          className="sr-only"
          tabIndex={-1}
          onChange={(e) => {
            upload(e.target.files?.[0])
            e.target.value = ""
          }}
        />
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="grid gap-1">
          <span className="text-muted-foreground">Or a file Sentinel already knows</span>
          <select
            className={nativeSelectClass}
            value=""
            disabled={!known.data?.items.length}
            onChange={(e) => {
              const a = known.data?.items.find((x) => x.id === e.target.value)
              if (a) onPick(a)
            }}
          >
            <option value="">{known.data?.items.length ? "Choose…" : known.loading ? "Loading…" : "No files yet"}</option>
            {known.data?.items.map((a) => (
              <option key={a.id} value={a.id}>
                {a.display_name} · {a.sha256.slice(0, 8)}
              </option>
            ))}
          </select>
        </label>
        <form
          className="grid gap-1"
          onSubmit={(e) => {
            e.preventDefault()
            if (path.trim()) void act.run(async () => onPick(await registerArtifact(path.trim())))
          }}
        >
          <label htmlFor="sbx-path" className="text-muted-foreground">
            Or type a path on this PC
          </label>
          <div className="flex gap-2">
            <Input id="sbx-path" value={path} onChange={(e) => setPath(e.target.value)} placeholder="C:\Users\you\Downloads\file.exe" className="font-mono" spellCheck={false} />
            <Button type="submit" variant="outline" disabled={!path.trim() || act.busy}>
              Use
            </Button>
          </div>
        </form>
      </div>
      {act.error && <ErrorNotice error={act.error} />}
    </div>
  )
}

// ------------------------------------------------------------------------------------------------ step 2: check and run

/** Failing checks of a blocked preflight, in plain words, each with the button the server's `fix` hint asks for. */
function Blockers({ checks, fixes }: { checks: SandboxCheck[]; fixes: SandboxFixes }) {
  const failing = checks.filter((c) => c.status !== "pass")
  const fixed = new Set<string>()
  return (
    <div role="alert" className={`grid gap-1.5 rounded-md border border-med/40 bg-med/6 px-2.5 py-2 ${FADE_IN}`}>
      <p className="font-medium text-med">The sandbox is not ready, so nothing was run.</p>
      <ul className="grid gap-1.5">
        {failing.map((c) => {
          const showFix = !!c.fix && !fixed.has(c.fix.action)
          if (c.fix) fixed.add(c.fix.action)
          return (
            <li key={c.id} className="flex flex-wrap items-center gap-2">
              <span className="min-w-0 flex-1 break-words">{c.detail || c.id}</span>
              {showFix && c.fix && <FixButton fix={c.fix} fixes={fixes} size="sm" variant="outline" />}
            </li>
          )
        })}
      </ul>
    </div>
  )
}

function RunPanel({
  file,
  status,
  fixes,
  onStarted,
  onStatusChanged,
}: {
  file: Artifact
  status: SandboxStatus | null
  fixes: SandboxFixes
  onStarted: (id: string) => void
  onStatusChanged: () => void
}) {
  const min = status?.limits.min_duration_s ?? 10
  const max = status?.limits.max_duration_s ?? 600
  const presets = DURATION_PRESETS.filter((p) => p.seconds >= min && p.seconds <= max)
  const [seconds, setSeconds] = useState(60)
  const [checks, setChecks] = useState<SandboxCheck[] | null>(null)
  const [pending, setPending] = useState<SandboxSession | null>(null)
  const act = useAction()
  const available = status?.execution.available === true
  const backendId = status?.setup?.backend_id ?? "sandboxie_plus"
  const chosen = presets.find((p) => p.seconds === seconds) ?? presets[0]

  const run = () =>
    act.run(async () => {
      setChecks(null)
      const pf = (await createPreflight(backendId, file.id)).preflight
      if (pf.result !== "ready") {
        setChecks(pf.checks)
        onStatusChanged()
        return
      }
      const s = await createSandboxSession({ preflight_id: pf.id, duration_s: chosen?.seconds ?? seconds, network: "off", timeout_behavior: "stop_session" })
      if (s.state !== "awaiting_approval") {
        setChecks([{ id: "session", status: "fail", detail: s.blockers[0] ?? "The server did not accept the run." }])
        return
      }
      setPending(s)
    })

  // closing the dialog without approving leaves nothing behind: the waiting session is stopped before anything ran
  const cancelPending = (s: SandboxSession) => {
    setPending(null)
    void stopSandboxSession(s.id).catch(() => undefined)
  }

  return (
    <div className="grid gap-3">
      <fieldset className="grid gap-1.5">
        <legend className="mb-1 text-muted-foreground">How long should it run?</legend>
        <div className="flex flex-wrap gap-2" role="radiogroup" aria-label="Run time">
          {presets.map((p) => (
            <Button key={p.seconds} role="radio" aria-checked={chosen?.seconds === p.seconds} variant={chosen?.seconds === p.seconds ? "default" : "outline"} onClick={() => setSeconds(p.seconds)}>
              {p.label}
            </Button>
          ))}
        </div>
        {chosen && <p className="text-[11px] text-muted-foreground">{chosen.hint}</p>}
      </fieldset>
      <p className="flex items-center gap-1.5 text-muted-foreground">
        <Icon icon={Alert02Icon} className="size-3.5" />
        Network is always off. The file can&apos;t reach the internet or other PCs, and it runs without administrator rights.
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <Button size="lg" disabled={!available || act.busy} onClick={() => void run()}>
          <Icon icon={PlayIcon} className="size-4" />
          {act.busy ? "Checking…" : "Run in sandbox"}
        </Button>
        <span className="text-[11px] text-muted-foreground">Sentinel re-checks the sandbox, then asks you to confirm.</span>
      </div>
      {!available && status && (
        <div className="flex flex-wrap items-center gap-2 text-med">
          <span className="min-w-0 flex-1">{status.execution.reason || "Finish the sandbox setup above first."}</span>
          {status.execution.fix && <FixButton fix={status.execution.fix} fixes={fixes} size="sm" variant="outline" />}
        </div>
      )}
      {checks && <Blockers checks={checks} fixes={fixes} />}
      {act.error && <ErrorNotice error={act.error} />}
      {pending && (
        <ApprovalDialog
          open
          onOpenChange={(o) => !o && cancelPending(pending)}
          title="Run this file in the sandbox?"
          description={`The file runs for up to ${fmtDuration(pending.duration_s)} inside the sandbox box with the network off. Sentinel runs a copy and stops it on time.`}
          acknowledge="I understand the file will run (sandboxed) and I want to run it."
          confirmLabel="Run now"
          onConfirm={async (c) => {
            const approval = await issueApproval(draftSandboxStart(pending), c)
            await startSandboxSession(pending.id, { approval, confirmation: c })
            setPending(null)
            onStarted(pending.id)
          }}
        >
          <p className="text-xs text-muted-foreground">
            File: <span className="font-medium text-foreground">{file.display_name}</span> · {fmtSize(file.size)} · sandbox is not a virtual machine; for files you distrust, use a VM.
          </p>
          <details>
            <summary className="cursor-pointer text-[11px] text-muted-foreground">Approval request (sent exactly as shown)</summary>
            <JsonText value={{ ...draftSandboxStart(pending), confirm: true }} className="mt-1" />
          </details>
        </ApprovalDialog>
      )}
    </div>
  )
}

// ------------------------------------------------------------------------------------------------ step 3: results

const quote = (s: string) => <span className="font-mono break-all">{s}</span>

function eventLine(e: SandboxEvent): ReactNode {
  const path = typeof e.target.path === "string" ? e.target.path : ""
  const image = typeof e.target.image === "string" ? e.target.image : typeof e.process?.image === "string" ? e.process.image : ""
  switch (e.kind) {
    case "process.start":
      return <>Started program {quote(image || `PID ${String(e.process?.pid ?? "?")}`)}</>
    case "process.exit":
      return <>Program stopped {quote(image || `PID ${String(e.process?.pid ?? "?")}`)}</>
    case "file.create":
      return <>Created file {quote(path)}</>
    case "file.write":
      return <>Changed file {quote(path)}</>
    case "file.delete":
      return <>Deleted file {quote(path)}</>
    default:
      return <>{e.kind.replace(/[._]/g, " ")}</>
  }
}

function Stat({ label, value, hint, tone }: { label: string; value: ReactNode; hint?: ReactNode; tone?: "med" | "high" }) {
  return (
    <div className={`grid gap-0.5 rounded-md border px-2.5 py-2 ${tone === "high" ? "border-high/40" : tone === "med" ? "border-med/40" : ""}`}>
      <span className="text-muted-foreground">{label}</span>
      <span className="text-base font-medium">{value}</span>
      {hint && <span className="text-[11px] break-words text-muted-foreground">{hint}</span>}
    </div>
  )
}

function PlainResults({ plain }: { plain: PlainRun }) {
  const { programs, files, startup } = plain
  return (
    <div className={`grid gap-3 ${FADE_IN}`}>
      <div className="flex flex-wrap items-center gap-2">
        <p className="font-medium">{plain.headline}</p>
        <Tag tone={plain.risk.tone}>{plain.risk.label}</Tag>
      </div>
      {plain.risk.reasons.length > 0 && (
        <ul className="list-disc pl-5 text-muted-foreground">
          {plain.risk.reasons.map((r, i) => (
            <li key={i}>{r}</li>
          ))}
        </ul>
      )}
      <div className="grid gap-2 sm:grid-cols-3">
        <Stat label="Programs it started" value={programs.count} hint={programs.names.length ? programs.names.join(", ") : undefined} />
        <Stat
          label="Files it created or changed"
          value={files.created + files.changed}
          hint={`${files.created} created · ${files.changed} changed · ${files.deleted} deleted (inside the box)`}
        />
        <Stat
          label="Touched startup locations"
          value={startup.touched ? `Yes (${startup.count})` : "None seen"}
          tone={startup.touched ? "high" : undefined}
          hint={startup.touched ? startup.examples.join(", ") || "Writes to places that run programs at login." : "Registry changes are not observed, so this covers files only."}
        />
      </div>
      {files.examples.length > 0 && (
        <ul className="grid gap-0.5 text-[11px] text-muted-foreground">
          {files.examples.map((p, i) => (
            <li key={i} className="font-mono break-all">
              {p}
            </li>
          ))}
        </ul>
      )}
      <div>
        <H3>What Sentinel could not see</H3>
        <ul className="mt-1 list-disc pl-5 text-muted-foreground">
          {plain.notObserved.map((t, i) => (
            <li key={i}>{t}</li>
          ))}
        </ul>
        <p className="mt-1 rounded-md border border-med/40 bg-med/6 px-2.5 py-1.5 text-med">Quiet is not clean: a quiet run never means the file is safe.</p>
      </div>
      {plain.escalate.recommended && (
        <div role="note" className="rounded-md border border-high/40 bg-high/6 px-2.5 py-2">
          <p className="font-medium">Recommended next step: use a virtual machine</p>
          <p className="text-muted-foreground">{plain.escalate.text}</p>
        </div>
      )}
    </div>
  )
}

function Results({ sessionId, onAnother, onStatusChanged }: { sessionId: string; onAnother: () => void; onStatusChanged: () => void }) {
  const { confirm } = useDialogs()
  const act = useAction()
  const [cleanupOpen, setCleanupOpen] = useState(false)
  const s = useV1Query(`sbx-run:${sessionId}`, (signal) => getSandboxSession(sessionId, { signal }))
  const session = s.data
  const active = !!session && (!!ACTIVE[session.state] || session.state === "awaiting_approval")
  const ended = !!session && !!ENDED[session.state]
  usePolling(s.reload, active)
  const live = useV1Query(active ? `sbx-live:${sessionId}` : null, (signal) => listSandboxEvents(sessionId, { after: 0, limit: 500 }, { signal }))
  usePolling(live.reload, active)
  const key = session ? `${sessionId}:${session.state}:${session.updated_at}` : null
  const rep = useV1Query(ended && key ? `sbx-rep:${key}` : null, (signal) => getSandboxReport(sessionId, { signal }))
  const evs = useV1Query(ended && key ? `sbx-evs:${key}` : null, (signal) => listSandboxEvents(sessionId, { after: 0, limit: 500 }, { signal }))
  const now = useNow(session?.state === "running")
  const changed = useCallback(() => {
    s.reload()
    onStatusChanged()
  }, [s, onStatusChanged])
  const left = session?.deadline_at ? Math.max(0, Math.round((Date.parse(session.deadline_at) - now) / 1000)) : null
  const recent = (live.data?.items ?? []).slice(-8).reverse()
  const plain = rep.data ? summarizeRun(rep.data.report, evs.data?.items ?? []) : null

  return (
    <div className="grid gap-3">
      {s.error && <ErrorNotice error={s.error} onRetry={s.reload} />}
      {s.loading && !session && <Loading />}
      {session && (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <SessionStateTag state={session.state} />
            <span className="font-medium">{STATE_TEXT[session.state] ?? session.state}</span>
            {session.state === "running" && left !== null && <span className="tnum text-muted-foreground">about {left} s left</span>}
            {session.state_reason && ENDED[session.state] && <span className="text-muted-foreground">({session.state_reason.replace(/_/g, " ")})</span>}
            <span className="ml-auto flex gap-2">
              {(session.state === "running" || session.state === "stopping") && (
                <Button
                  variant="outline"
                  disabled={act.busy}
                  onClick={async () => {
                    const ok = await confirm({ title: "Stop the run now?", description: "Stops only the programs inside the sandbox box. Nothing else on your PC is touched.", action: "Stop now" })
                    if (ok)
                      await act.run(async () => {
                        await stopSandboxSession(session.id)
                        changed()
                      })
                  }}
                >
                  <Icon icon={StopIcon} className="size-3.5" />
                  Stop now
                </Button>
              )}
              {session.state === "interrupted" && session.requires_reconciliation && (
                <Button
                  variant="outline"
                  disabled={act.busy}
                  onClick={() =>
                    act.run(async () => {
                      await reconcileSandboxSession(session.id)
                      changed()
                    })
                  }
                >
                  Confirm it is gone
                </Button>
              )}
              {CLEANABLE[session.state] && (
                <Button variant="outline" disabled={act.busy} onClick={() => setCleanupOpen(true)}>
                  Clean up
                </Button>
              )}
              {ended && (
                <Button onClick={onAnother}>
                  Run another file
                </Button>
              )}
            </span>
          </div>
          {act.error && <ErrorNotice error={act.error} />}
          {session.blockers.length > 0 && session.state === "blocked" && (
            <ul className="list-disc pl-5 text-med">
              {session.blockers.map((b, i) => (
                <li key={i}>{b}</li>
              ))}
            </ul>
          )}
          {active && (
            <div aria-live="polite" className="grid gap-1 rounded-md border px-2.5 py-2">
              <span className="text-muted-foreground">
                What it is doing now · {live.data?.page.total ?? 0} event{live.data?.page.total === 1 ? "" : "s"} so far
              </span>
              {recent.length ? (
                <ul className="grid gap-0.5">
                  {recent.map((e) => (
                    <li key={e.id} className={FADE_IN}>
                      {eventLine(e)} <span className="text-muted-foreground">{fmtTime(e.at ?? e.collected_at)}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <Muted>Nothing observed yet. Quiet is not clean.</Muted>
              )}
            </div>
          )}
          {ended && rep.loading && !rep.data && <Loading label="Reading the report…" />}
          {rep.error && <ErrorNotice error={rep.error} onRetry={rep.reload} />}
          {plain && <PlainResults plain={plain} />}
          {ended && (
            <details className="rounded-md border px-2.5 py-2">
              <summary className="cursor-pointer font-medium">Show details</summary>
              <div className="mt-2 grid gap-2">
                <div className="flex flex-wrap items-center gap-2 text-muted-foreground">
                  <span>Run</span>
                  <CopyValue value={session.id} />
                  <span>· file</span>
                  <CopyValue value={session.artifact_sha256} />
                </div>
                <Tabs defaultValue="report" className="flex flex-col rounded-lg border">
                  <TabsList aria-label="Technical details">
                    <TabsTrigger value="report">Report</TabsTrigger>
                    <TabsTrigger value="events">Events</TabsTrigger>
                  </TabsList>
                  <TabsContent value="report">
                    <ReportPanel key={session.updated_at} sessionId={session.id} />
                  </TabsContent>
                  <TabsContent value="events">
                    <EventsList key={session.updated_at} sessionId={session.id} />
                  </TabsContent>
                </Tabs>
              </div>
            </details>
          )}
          <CleanupDialog sessionId={session.id} open={cleanupOpen} onOpenChange={setCleanupOpen} onDone={changed} />
        </>
      )}
    </div>
  )
}

// ------------------------------------------------------------------------------------------------ the flow

export function RunFlow({
  status,
  fixes,
  initialArtifactId,
  onStatusChanged,
  onSession,
}: {
  status: SandboxStatus | null
  fixes: SandboxFixes
  initialArtifactId?: string | null
  onStatusChanged: () => void
  onSession?: (id: string) => void
}) {
  const [file, setFile] = useState<Artifact | null>(null)
  const [sessionId, setSessionId] = useState<string | null>(null)
  const pre = useV1Query(initialArtifactId ? `sbx-pre:${initialArtifactId}` : null, (signal) => getArtifact(initialArtifactId ?? "", { signal }))
  const preId = pre.data?.id
  useEffect(() => {
    // a file chosen from elsewhere in the app (e.g. an investigation) is pre-selected once it has loaded
    if (pre.data) {
      setFile(pre.data)
      setSessionId(null)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- only when a different pre-chosen artifact arrives
  }, [preId])

  const reset = () => {
    setFile(null)
    setSessionId(null)
  }
  return (
    <div className="grid gap-3" data-testid="run-flow">
      <StepSection n={1} title="Choose a file" state={file ? "done" : "active"}>
        {file ? <FileChip file={file} onChange={reset} /> : <ChooseFile onPick={(a) => setFile(a)} />}
        {pre.error && <ErrorNotice error={pre.error} onRetry={pre.reload} />}
      </StepSection>
      {file && !sessionId && (
        <StepSection n={2} title="Check and run" state="active">
          <RunPanel
            key={file.id}
            file={file}
            status={status}
            fixes={fixes}
            onStatusChanged={onStatusChanged}
            onStarted={(id) => {
              setSessionId(id)
              onSession?.(id)
              onStatusChanged()
            }}
          />
        </StepSection>
      )}
      {sessionId && (
        <StepSection n={3} title="Results" state="active">
          <Results key={sessionId} sessionId={sessionId} onAnother={reset} onStatusChanged={onStatusChanged} />
        </StepSection>
      )}
      {!file && !sessionId && <StepSection n={2} title="Check and run" state="todo" summary="Pick a file first." />}
    </div>
  )
}
