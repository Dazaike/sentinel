import { describe, expect, test } from "bun:test"
import { cancelJob } from "./api"
import { applyEvent, followJob, initialView } from "./jobs"
import { fakeClient, jobJson, jsonResponse, sseResponse } from "./testkit"
import { job as jobCheck } from "./types"
import { parse } from "./validate"

const queued = parse(jobCheck, jobJson())
const ev = (seq: number, type: string, data: Record<string, unknown>) => `id: ${seq}\nevent: ${type}\ndata: ${JSON.stringify({ seq, at: "2026-01-01T00:00:00.000Z", type, data })}\n\n`
const noSleep = async () => {}

describe("applyEvent", () => {
  test("tracks state, stages, nullable progress, refs, partial and dedupes replays", () => {
    let v = initialView(queued)
    v = applyEvent(v, { seq: 1, at: "t", type: "state", data: { state: "running" } })
    v = applyEvent(v, { seq: 2, at: "t", type: "stage", data: { stage: "context", progress: null } })
    expect(v.progress).toBeNull()
    v = applyEvent(v, { seq: 3, at: "t", type: "progress", data: { stage: "model", progress: 0.5 } })
    v = applyEvent(v, { seq: 4, at: "t", type: "result_ref", data: { kind: "analysis", id: "an_1" } })
    v = applyEvent(v, { seq: 5, at: "t", type: "partial", data: { keys: ["claims"] } })
    const replay = applyEvent(v, { seq: 3, at: "t", type: "progress", data: { stage: "other", progress: 0.9 } })
    expect(replay).toBe(v)
    expect(v.state).toBe("running")
    expect(v.stages).toEqual(["context", "model"])
    expect(v.progress).toBe(0.5)
    expect(v.resultRefs).toEqual([{ kind: "analysis", id: "an_1" }])
    expect(v.partialKeys).toEqual(["claims"])
  })

  test("progress outside 0..1 is treated as unmeasurable, never fabricated", () => {
    const v = applyEvent(initialView(queued), { seq: 1, at: "t", type: "progress", data: { progress: 7 } })
    expect(v.progress).toBeNull()
  })

  test("an unknown state is an invalid response", () => {
    expect(() => applyEvent(initialView(queued), { seq: 1, at: "t", type: "state", data: { state: "exploded" } })).toThrow("unknown job state")
  })
})

describe("followJob", () => {
  test("streams over SSE with the token header and Last-Event-ID, then fetches the final job", async () => {
    const final = jobJson({ state: "completed", result_refs: [{ kind: "analysis", id: "an_1" }], result: {} })
    const { client, calls } = fakeClient((c) => {
      if (c.url.startsWith("/api/v1/jobs/job_test/events")) {
        return sseResponse([
          "retry: 3000\n\n",
          ev(1, "state", { state: "running" }),
          ev(2, "stage", { stage: "model", progress: null }).slice(0, 20),
          ev(2, "stage", { stage: "model", progress: null }).slice(20),
          ev(3, "result_ref", { kind: "analysis", id: "an_1" }),
          ev(4, "state", { state: "completed" }),
          'event: end\ndata: {"state":"completed","after":4}\n\n',
        ])
      }
      return jsonResponse(200, final)
    })
    const updates: string[] = []
    const { view, job } = await followJob(queued, { client, onUpdate: (v) => updates.push(v.state) })
    expect(calls[0].headers["accept"]).toBe("text/event-stream")
    expect(calls[0].headers["x-token"]).toBeDefined()
    expect(calls[0].headers["last-event-id"]).toBe("0")
    expect(calls[0].url).toBe("/api/v1/jobs/job_test/events?after=0")
    expect(view.state).toBe("completed")
    expect(view.transport).toBe("sse")
    expect(view.stages).toEqual(["model"])
    expect(job.result_refs).toEqual([{ kind: "analysis", id: "an_1" }])
    expect(updates).toContain("running")
  })

  test("falls back to polling when the stream is refused (429 stream cap)", async () => {
    let polls = 0
    const { client, calls } = fakeClient((c) => {
      if (c.headers["accept"] === "text/event-stream") return jsonResponse(429, { error: { code: "rate_limited", message: "too many streams", request_id: "r" } })
      if (c.url.includes("/events")) {
        polls++
        const after = Number(new URL(c.url, "http://x").searchParams.get("after"))
        if (after === 0)
          return jsonResponse(200, {
            items: [{ seq: 1, at: "t", type: "state", data: { state: "running" } }],
            page: { limit: 200, offset: 0, total: null },
            after: 0,
            next_after: 1,
            job: { id: "job_test", state: "running", stage: null, progress: null },
            terminal: false,
          })
        return jsonResponse(200, {
          items: [{ seq: 2, at: "t", type: "state", data: { state: "partial", error: { code: "provider_error", message: "1 of 2 failed" } } }],
          page: { limit: 200, offset: 0, total: null },
          after: 1,
          next_after: 2,
          job: { id: "job_test", state: "partial", stage: null, progress: null },
          terminal: true,
        })
      }
      return jsonResponse(200, jobJson({ state: "partial", error: { code: "provider_error", message: "1 of 2 failed" } }))
    })
    const { view } = await followJob(queued, { client, sleep: noSleep })
    expect(polls).toBe(2)
    expect(view.transport).toBe("polling")
    expect(view.state).toBe("partial")
    expect(view.error).toEqual({ code: "provider_error", message: "1 of 2 failed" })
    expect(calls.some((c) => c.url.includes("after=1"))).toBe(true)
  })

  test("a malformed event stream is surfaced, not ignored", async () => {
    const { client } = fakeClient(() => sseResponse(["id: 1\nevent: state\ndata: {not json}\n\n"]))
    const err = await followJob(queued, { client }).catch((e) => e)
    expect(err.code).toBe("invalid_response")
  })

  test("abort stops following with a typed aborted error", async () => {
    const ac = new AbortController()
    const { client } = fakeClient(() => {
      ac.abort()
      throw new DOMException("aborted", "AbortError")
    })
    const err = await followJob(queued, { client, signal: ac.signal }).catch((e) => e)
    expect(err.code).toBe("aborted")
  })

  test("already terminal jobs are fetched once without streaming", async () => {
    const done = parse(jobCheck, jobJson({ state: "cancelled" }))
    const { client, calls } = fakeClient(() => jsonResponse(200, jobJson({ state: "cancelled" })))
    const { view } = await followJob(done, { client })
    expect(view.state).toBe("cancelled")
    expect(calls).toHaveLength(1)
    expect(calls[0].url).toBe("/api/v1/jobs/job_test")
  })
})

describe("cancel", () => {
  test("posts an empty body to the cancel sub-resource", async () => {
    const { client, calls } = fakeClient(() => jsonResponse(200, jobJson({ state: "cancel_requested" })))
    const j = await cancelJob("job_test", client)
    expect(j.state).toBe("cancel_requested")
    expect(calls[0].method).toBe("POST")
    expect(calls[0].url).toBe("/api/v1/jobs/job_test/cancel")
    expect(calls[0].body).toEqual({})
  })

  test("cancelling a finished job surfaces the conflict", async () => {
    const { client } = fakeClient(() => jsonResponse(409, { error: { code: "conflict", message: "job already finished", request_id: "r" } }))
    const err = await cancelJob("job_test", client).catch((e) => e)
    expect(err.code).toBe("conflict")
  })
})
