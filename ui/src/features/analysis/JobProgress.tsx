import { useEffect, useRef, useState } from "react"
import { Cancel01Icon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { Icon } from "@/components/common"
import { cancelJob } from "@/lib/v1/api"
import { isAborted, toV1Error, type V1Error } from "@/lib/v1/errors"
import { followJob, initialView, isTerminal, type JobView } from "@/lib/v1/jobs"
import type { Job, JobState } from "@/lib/v1/types"
import { cn } from "@/lib/utils"
import { ErrorNotice, ProgressBar, Tag } from "@/features/shared/kit"

const STATE_LABEL: Record<JobState, string> = {
  queued: "Queued",
  preflight: "Checking",
  awaiting_approval: "Awaiting approval",
  running: "Running",
  cancel_requested: "Cancelling",
  cancelled: "Cancelled",
  partial: "Partially completed",
  completed: "Completed",
  failed: "Failed",
  interrupted: "Interrupted (Sentinel restarted)",
  blocked: "Blocked",
}

const STATE_TONE: Partial<Record<JobState, "high" | "med" | "ok" | "info">> = {
  completed: "ok",
  partial: "med",
  failed: "high",
  blocked: "high",
  interrupted: "med",
  cancelled: undefined,
}

export function JobStateTag({ state }: { state: JobState }) {
  return <Tag tone={STATE_TONE[state] ?? (isTerminal(state) ? undefined : "info")}>{STATE_LABEL[state]}</Tag>
}

export interface JobOutcome {
  view: JobView
  job: Job
}

/**
 * Follows one job (SSE with polling fallback), shows stage-based progress and lets the user cancel.
 * `onDone` fires once with the terminal job; `onError` if following it failed (the job itself may still run
 * on the server). The component never retries on its own.
 */
export function JobProgress({
  job,
  title,
  onDone,
  onError,
  compact,
}: {
  job: Job
  title: string
  onDone?: (o: JobOutcome) => void
  onError?: (e: V1Error) => void
  compact?: boolean
}) {
  const [view, setView] = useState<JobView>(() => initialView(job))
  const [error, setError] = useState<V1Error | null>(null)
  const [cancelling, setCancelling] = useState(false)
  const [cancelError, setCancelError] = useState<V1Error | null>(null)
  const done = useRef(onDone)
  const failed = useRef(onError)
  useEffect(() => {
    done.current = onDone
    failed.current = onError
  })

  useEffect(() => {
    const ac = new AbortController()
    followJob(job, { signal: ac.signal, onUpdate: setView }).then(
      (o) => done.current?.(o),
      (e) => {
        if (isAborted(e)) return
        const err = toV1Error(e)
        setError(err)
        failed.current?.(err)
      },
    )
    return () => ac.abort()
  }, [job])

  const cancel = async () => {
    setCancelling(true)
    setCancelError(null)
    try {
      const j = await cancelJob(view.id)
      setView((v) => ({ ...v, state: j.state }))
    } catch (e) {
      setCancelError(toV1Error(e))
    } finally {
      setCancelling(false)
    }
  }

  const terminal = isTerminal(view.state)
  return (
    <div className={cn("rounded-lg border bg-panel px-3 py-2.5", compact && "py-2")} aria-live="polite">
      <div className="flex flex-wrap items-center gap-2">
        {!terminal && <Spinner className="size-3.5 text-muted-foreground" />}
        <span className="text-xs font-medium">{title}</span>
        <JobStateTag state={view.state} />
        <span className="flex-1" />
        {view.transport && !terminal && <span className="text-[10px] text-muted-foreground">{view.transport === "sse" ? "live updates" : "polling for updates"}</span>}
        {!terminal && (
          <Button variant="outline" size="sm" disabled={cancelling || view.state === "cancel_requested"} onClick={cancel}>
            <Icon icon={Cancel01Icon} className="size-3" />
            {view.state === "cancel_requested" ? "Cancelling…" : "Cancel"}
          </Button>
        )}
      </div>
      {!terminal && (
        <div className="mt-2">
          <ProgressBar value={view.progress} label={`${title} progress`} />
        </div>
      )}
      {view.stages.length > 0 && (
        <ol aria-label="Stages" className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-[11px]">
          {view.stages.map((s) => (
            <li key={s} className={cn("font-mono", s === view.stage && !terminal ? "text-foreground" : "text-muted-foreground")}>
              {s === view.stage && !terminal ? "▸ " : "✓ "}
              {s}
            </li>
          ))}
        </ol>
      )}
      {view.message && !terminal && <p className="mt-1.5 text-[11px] break-words text-muted-foreground">{view.message}</p>}
      {view.state === "partial" && (
        <p className="mt-2 text-xs text-med">
          Some steps did not finish{view.error ? `: ${view.error.message}` : "."} Results below are incomplete.
        </p>
      )}
      {(view.state === "failed" || view.state === "blocked" || view.state === "interrupted") && view.error && (
        <p className="mt-2 text-xs break-words text-high">
          <span className="font-mono">{view.error.code}</span>: {view.error.message}
        </p>
      )}
      {view.lateResultDiscarded && <p className="mt-1 text-[11px] text-muted-foreground">A result that arrived after the time limit was discarded.</p>}
      {view.logs.length > 0 && !compact && (
        <details className="mt-2">
          <summary className="cursor-pointer text-[11px] text-muted-foreground">Log ({view.logs.length})</summary>
          <ol className="mt-1 max-h-40 overflow-auto font-mono text-[11px] text-muted-foreground">
            {view.logs.map((l, i) => (
              <li key={i} className="break-all">
                {l.message}
              </li>
            ))}
          </ol>
        </details>
      )}
      {error && <ErrorNotice error={error} />}
      {cancelError && <ErrorNotice error={cancelError} />}
    </div>
  )
}
