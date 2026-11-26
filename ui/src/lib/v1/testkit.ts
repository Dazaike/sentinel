// Test helpers (imported only by *.test.ts files): a recording fake fetch for V1Client.
import { V1Client, type FetchLike } from "./client"

export interface Call {
  url: string
  method: string
  headers: Record<string, string>
  body: unknown
}

export type Handler = (call: Call) => Response | Promise<Response>

export const TEST_TOKEN = "tok_0123456789abcdef"

export function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", "X-Request-Id": "req_test", ...headers } })
}

export function sseResponse(chunks: string[]) {
  const enc = new TextEncoder()
  const stream = new ReadableStream<Uint8Array>({
    start(c) {
      for (const ch of chunks) c.enqueue(enc.encode(ch))
      c.close()
    },
  })
  return new Response(stream, { status: 200, headers: { "Content-Type": "text/event-stream" } })
}

export function fakeClient(handler: Handler) {
  const calls: Call[] = []
  const fetchImpl: FetchLike = async (url, init) => {
    const headers: Record<string, string> = {}
    new Headers(init.headers).forEach((v, k) => (headers[k] = v))
    const call: Call = { url, method: init.method ?? "GET", headers, body: typeof init.body === "string" ? JSON.parse(init.body) : undefined }
    calls.push(call)
    return handler(call)
  }
  return { client: new V1Client({ token: TEST_TOKEN, fetch: fetchImpl }), calls }
}

export const jobJson = (over: Record<string, unknown> = {}) => ({
  schema_version: 1,
  id: "job_test",
  type: "ai.explain",
  pool: "light",
  state: "queued",
  stage: null,
  progress: null,
  error: null,
  result_refs: [],
  cancel_requested: false,
  investigation_id: "inv_x",
  params: {},
  timeout_s: 300,
  created_at: "2026-01-01T00:00:00.000Z",
  started_at: null,
  finished_at: null,
  updated_at: "2026-01-01T00:00:00.000Z",
  limitations: [],
  ...over,
})
