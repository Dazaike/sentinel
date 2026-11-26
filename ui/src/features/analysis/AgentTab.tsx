import { useEffect, useState } from "react"
import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { ErrorNotice, Field, Muted, Tag, textareaClass, Unavailable } from "@/features/shared/kit"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { getAgentRun, getSettings, listAgentRuns, startAgentRun } from "@/lib/v1/api"
import type { AgentRun, Job } from "@/lib/v1/types"
import { JobProgress } from "./JobProgress"

const TONE: Partial<Record<AgentRun["status"], "high" | "med" | "ok" | "info">> = { completed: "ok", failed: "high", interrupted: "med", running: "info", queued: "info" }

function Output({ text }: { text: string }) {
  return <pre className="max-h-96 overflow-auto rounded-md border bg-muted/30 px-3 py-2 font-mono text-[11px] whitespace-pre-wrap">{text || "(no output yet)"}</pre>
}

/**
 * Autonomous background agent: runs the installed omp CLI with all tools and no per-action approval (Settings switch
 * `agent.enabled`). Output is rendered as plain text only.
 */
export function AgentTab({ investigationId }: { investigationId: string }) {
  const settings = useV1Query("settings", (signal) => getSettings({ signal }))
  const history = useV1Query(`agent-runs:${investigationId}`, (signal) => listAgentRuns({ limit: 20, offset: 0, investigation_id: investigationId }, { signal }))
  const [task, setTask] = useState("")
  const [job, setJob] = useState<Job | null>(null)
  const [runId, setRunId] = useState<string | null>(null)
  const [live, setLive] = useState("")
  const start = useAction()

  // Follow the running run's output every 2 s (the job progress bar below handles state and Cancel).
  useEffect(() => {
    if (!runId || !job) return
    let stop = false
    const tick = () =>
      getAgentRun(runId).then(
        (r) => !stop && setLive(r.output),
        () => undefined,
      )
    const t = setInterval(tick, 2000)
    void tick()
    return () => {
      stop = true
      clearInterval(t)
    }
  }, [runId, job])

  const on = settings.data?.items.find((i) => i.key === "agent.enabled")?.value === true
  if (settings.data && !on) return <Unavailable title="Autonomous agent is off" reason="Turn it on in Settings → Autonomous agent." />
  const busy = job !== null || start.busy
  const run = () =>
    start.run(async () => {
      const r = await startAgentRun({ task: task.trim(), investigation_id: investigationId })
      setLive("")
      setRunId(r.run_id)
      setJob(r.job)
    })

  return (
    <div className="grid gap-3 px-4 py-3">
      <p className="text-[11px] text-muted-foreground">
        Runs omp in the background with every tool (shell, files, web search) and no per-action approval. Evidence can contain text written by malware, which may try to steer it.
      </p>
      <form
        className="grid gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          if (task.trim() && !busy) void run()
        }}
      >
        <Field label="Task for the agent">
          {(id) => <textarea id={id} className={textareaClass} value={task} maxLength={4000} onChange={(e) => setTask(e.target.value)} placeholder="e.g. Find out what serein.exe is and whether it is safe to keep" disabled={busy} />}
        </Field>
        <div>
          <Button type="submit" size="sm" disabled={!task.trim() || busy || !on}>
            {start.busy && <Spinner className="size-3.5" />}
            Run agent
          </Button>
        </div>
      </form>
      {start.error && <ErrorNotice error={start.error} />}
      {job && (
        <div className="grid gap-2">
          <JobProgress
            key={job.id}
            job={job}
            title="Agent"
            onDone={() => {
              if (runId) void getAgentRun(runId).then((r) => setLive(r.output))
              setJob(null)
              history.reload()
            }}
            onError={() => setJob(null)}
          />
          <Output text={live} />
        </div>
      )}
      {history.data && history.data.items.length > 0 && (
        <div className="grid gap-1.5">
          <div className="text-xs font-medium">Previous runs</div>
          {history.data.items.map((r) => (
            <details key={r.id} className="rounded-md border px-3 py-2">
              <summary className="flex cursor-pointer flex-wrap items-center gap-2 text-xs">
                <Tag tone={TONE[r.status]}>{r.status}</Tag>
                <span className="min-w-0 flex-1 truncate">{r.task}</span>
                <Muted>{fmtTime(r.created_at)}</Muted>
              </summary>
              <div className="mt-2">
                <Output text={r.output} />
                {r.error && <p className="mt-1 text-[11px] text-high">{r.error}</p>}
              </div>
            </details>
          ))}
        </div>
      )}
    </div>
  )
}
