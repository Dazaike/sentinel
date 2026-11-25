/**
 * Job following: authenticated SSE over `fetch` streaming (token in the `X-Token` header, never the URL),
 * falling back to `GET /jobs/:id/events?after=` polling when streaming is refused (429 stream cap, proxy,
 * old backend) or breaks. Events are gapless per job, so `seq` de-duplicates replays across reconnects.
 */
import { getJob } from "./api"
import { v1, type V1Client } from "./client"
import { toV1Error, V1Error } from "./errors"
import { SSEParser } from "./sse"
import { JOB_STATES, jobEvent, jobEventsPage, TERMINAL_STATES, type Job, type JobEvent, type JobState, type ResultRef } from "./types"
import { InvalidResponseError, parse } from "./validate"

export interface JobView {
  id: string
  type: string
  state: JobState
  stage: string | null
  /** Measured fraction, or null when the stage cannot measure progress (render indeterminate). */
  progress: number | null
  message: string | null
  /** Stages in the order they were first seen. */
  stages: string[]
  logs: { at: string; message: string }[]
  error: { code: string; message: string } | null
  resultRefs: ResultRef[]
  partialKeys: string[] | null
  lateResultDiscarded: boolean
  lastSeq: number
  transport: "sse" | "polling" | null
}

export const isTerminal = (s: JobState) => TERMINAL_STATES.includes(s)

const MAX_LOGS = 200

export function initialView(job: Job): JobView {
  return {
    id: job.id,
    type: job.type,
    state: job.state,
    stage: job.stage,
    progress: job.progress,
    message: null,
    stages: job.stage ? [job.stage] : [],
    logs: [],
    error: job.error ? { code: job.error.code, message: job.error.message } : null,
    resultRefs: job.result_refs,
    partialKeys: null,
    lateResultDiscarded: false,
    lastSeq: 0,
    transport: null,
  }
}

const asStr = (v: unknown) => (typeof v === "string" ? v : null)

/** Pure reducer. Events at or below `lastSeq` are replays and are ignored. */
export function applyEvent(v: JobView, ev: JobEvent): JobView {
  if (ev.seq <= v.lastSeq) return v
  const d = ev.data
  const next: JobView = { ...v, lastSeq: ev.seq }
  switch (ev.type) {
    case "state": {
      const s = d.state
      if (typeof s !== "string" || !(JOB_STATES as readonly string[]).includes(s)) throw new InvalidResponseError(`$.events[${ev.seq}].data.state`, "unknown job state")
      next.state = s as JobState
      const e = d.error as Record<string, unknown> | undefined
      if (e && typeof e === "object" && typeof e.code === "string") next.error = { code: e.code, message: asStr(e.message) ?? e.code }
      break
    }
    case "stage":
    case "progress": {
      const stage = asStr(d.stage)
      if (stage) {
        next.stage = stage
        if (!v.stages.includes(stage)) next.stages = [...v.stages, stage]
      }
      const p = d.progress
      next.progress = typeof p === "number" && p >= 0 && p <= 1 ? p : null
      next.message = asStr(d.message) ?? (ev.type === "stage" ? null : v.message)
      break
    }
    case "log": {
      const m = asStr(d.message) ?? JSON.stringify(d).slice(0, 500)
      next.logs = [...v.logs, { at: ev.at, message: m }].slice(-MAX_LOGS)
      break
    }
    case "partial":
      next.partialKeys = Array.isArray(d.keys) ? d.keys.filter((k): k is string => typeof k === "string") : []
      break
    case "result_ref": {
      const kind = asStr(d.kind)
      const id = asStr(d.id)
      if (kind && id && !v.resultRefs.some((r) => r.kind === kind && r.id === id)) next.resultRefs = [...v.resultRefs, { kind, id }]
      break
    }
    case "late_result_discarded":
      next.lateResultDiscarded = true
      break
  }
  return next
}

/** Merge the authoritative job record (after terminal or on resync). */
export function mergeJob(v: JobView, job: Job): JobView {
  return {
    ...v,
    state: job.state,
    stage: job.stage ?? v.stage,
    progress: job.progress,
    error: job.error ? { code: job.error.code, message: job.error.message } : v.error,
    resultRefs: job.result_refs.length ? job.result_refs : v.resultRefs,
  }
}

export function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  const { promise, resolve, reject } = Promise.withResolvers<void>()
  if (signal?.aborted) {
    reject(new V1Error("aborted", "Request cancelled"))
    return promise
  }
  const stop = () => {
    clearTimeout(t)
    reject(new V1Error("aborted", "Request cancelled"))
  }
  const t = setTimeout(() => {
    signal?.removeEventListener("abort", stop)
    resolve()
  }, ms)
  signal?.addEventListener("abort", stop, { once: true })
  return promise
}

export interface FollowOptions {
  client?: V1Client
  signal?: AbortSignal
  onUpdate?: (v: JobView) => void
  /** Polling interval for the fallback path. */
  pollMs?: number
  /** Set false to skip SSE (tests, or after the stream cap was hit). */
  sse?: boolean
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>
}

class Fallback extends Error {}

/** Streams events into `box.view` until the job ends; throws `Fallback` when streaming is not usable. */
async function followSSE(client: V1Client, box: { view: JobView }, emit: (v: JobView) => void, signal?: AbortSignal): Promise<void> {
  let idle = 0
  for (;;) {
    const r = await client.raw("GET", `/jobs/${encodeURIComponent(box.view.id)}/events`, {
      query: { after: box.view.lastSeq },
      headers: { Accept: "text/event-stream", "Last-Event-ID": String(box.view.lastSeq) },
      signal,
    })
    if (!r.ok || !(r.headers.get("Content-Type") ?? "").includes("text/event-stream") || !r.body) {
      await r.body?.cancel().catch(() => {})
      throw new Fallback(`stream refused (HTTP ${r.status})`)
    }
    const before = box.view.lastSeq
    const parser = new SSEParser()
    const reader = r.body.pipeThrough(new TextDecoderStream()).getReader()
    let reconnect = false
    try {
      read: for (;;) {
        const { value, done } = await reader.read()
        if (done) break
        for (const m of parser.feed(value)) {
          if (m.event === "end") return
          if (m.event === "reconnect") {
            reconnect = true
            break read
          }
          let raw: unknown
          try {
            raw = JSON.parse(m.data)
          } catch {
            throw new V1Error("invalid_response", "$.event: SSE data is not JSON")
          }
          box.view = { ...applyEvent(box.view, parse(jobEvent, raw, "$.event")), transport: "sse" }
          emit(box.view)
        }
      }
    } catch (e) {
      if (e instanceof InvalidResponseError) throw new V1Error("invalid_response", e.message)
      throw e
    } finally {
      reader.cancel().catch(() => {})
    }
    if (isTerminal(box.view.state)) return
    // Server-requested reconnect is normal; a stream that keeps dropping without progress is not.
    idle = box.view.lastSeq > before || reconnect ? 0 : idle + 1
    if (idle >= 3) throw new Fallback("stream keeps closing")
  }
}

/**
 * Follow a job until it is terminal. Resolves with the final view and the full job record
 * (including `result`/`partial`). Rejects with V1Error (`aborted` when the signal fires).
 */
export async function followJob(job: Job, opts: FollowOptions = {}): Promise<{ view: JobView; job: Job }> {
  const client = opts.client ?? v1()
  const wait = opts.sleep ?? sleep
  const emit = (v: JobView) => opts.onUpdate?.(v)
  let view = initialView(job)
  emit(view)
  try {
    if (!isTerminal(view.state) && opts.sse !== false) {
      const box = { view }
      try {
        await followSSE(client, box, emit, opts.signal)
      } catch (e) {
        const err = e instanceof Fallback ? null : toV1Error(e)
        // Aborts and malformed streams surface; transport problems fall back to polling.
        if (err && (err.code === "aborted" || err.code === "invalid_response")) throw err
      }
      view = box.view
    }
    while (!isTerminal(view.state)) {
      const page = await client.get(`/jobs/${encodeURIComponent(view.id)}/events`, jobEventsPage, {
        query: { after: view.lastSeq },
        signal: opts.signal,
      })
      for (const ev of page.items) view = applyEvent(view, ev)
      view = { ...view, state: page.job.state, stage: page.job.stage ?? view.stage, progress: page.job.progress, transport: "polling" }
      if (page.job.stage && !view.stages.includes(page.job.stage)) view.stages = [...view.stages, page.job.stage]
      emit(view)
      if (page.terminal || isTerminal(view.state)) break
      await wait(opts.pollMs ?? 1500, opts.signal)
    }
    const final = await getJob(view.id, { signal: opts.signal }, client)
    view = mergeJob(view, final)
    emit(view)
    return { view, job: final }
  } catch (e) {
    if (e instanceof InvalidResponseError) throw new V1Error("invalid_response", e.message)
    throw toV1Error(e)
  }
}
