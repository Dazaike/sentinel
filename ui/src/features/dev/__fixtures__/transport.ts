// DEV-ONLY fixture transport. Loaded exclusively through the `import.meta.env.DEV && ?fixtures` guard in
// App.tsx, so production builds never contain it. It answers only the endpoints of feature packages that are
// not merged yet (AI, intel, static, rules) with clearly synthetic data and forwards everything else (the
// real foundation: investigations, evidence, jobs, settings, audit, approvals for real actions) to the server.
import { readToken, setV1Client, V1Client, type FetchLike } from "@/lib/v1/client"
import type { Job } from "@/lib/v1/types"
import { fxAnalysis, fxEstimateCloud, fxEstimateLocal, fxProviders } from "@/features/analysis/__fixtures__/analysis"
import { fxIntelProviders, fxResearch, fxSources } from "@/features/research/__fixtures__/research"
import { fxExceptions, fxExpiredProposal, fxInvalidProposal, fxPreview, fxProposal } from "@/features/rules/__fixtures__/rules"
import { fxCapabilities, fxImports, fxStatic, fxStrings, fxTools } from "@/features/static/__fixtures__/static"

const FIXTURE_ACTIONS = new Set(["ai.cloud_transfer", "intel.lookup", "rules.accept", "rules.rollback"])

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", "X-Request-Id": "req_fixture" } })

const iso = (ms = Date.now()) => new Date(ms).toISOString()

interface FxJob {
  job: Job
  refs: { kind: string; id: string }[]
  cancelled: boolean
}

const jobs = new Map<string, FxJob>()
let seq = 0

function fxJob(type: string, refs: { kind: string; id: string }[], investigationId: string | null = null): Job {
  const id = `job_fx${(++seq).toString().padStart(26, "0")}`
  const job: Job = {
    id,
    type,
    state: "queued",
    stage: null,
    progress: null,
    error: null,
    result_refs: [],
    cancel_requested: false,
    investigation_id: investigationId,
    created_at: iso(),
    started_at: null,
    finished_at: null,
    updated_at: iso(),
    limitations: ["Dev fixture job: synthetic, nothing ran."],
  }
  jobs.set(id, { job, refs, cancelled: false })
  return job
}

function finished(fx: FxJob): Job {
  const state = fx.cancelled ? "cancelled" : "completed"
  return { ...fx.job, state, stage: "done", progress: null, result_refs: fx.cancelled ? [] : fx.refs, finished_at: iso(), result: fx.cancelled ? null : {} }
}

function events(fx: FxJob) {
  const at = iso()
  const evs = [
    { seq: 1, at, type: "state", data: { state: "running" } },
    { seq: 2, at, type: "stage", data: { stage: "fixture", progress: null, message: "Synthetic stage (dev fixtures)" } },
    { seq: 3, at, type: "progress", data: { stage: "fixture", progress: 1 } },
    ...(fx.cancelled ? [] : fx.refs.map((r, i) => ({ seq: 4 + i, at, type: "result_ref", data: r }))),
  ]
  const last = evs.length + 1
  evs.push({ seq: last, at, type: "state", data: { state: fx.cancelled ? "cancelled" : "completed" } })
  return evs
}

function route(method: string, path: string, query: URLSearchParams, body: Record<string, unknown>, accept: string): Response | null {
  const m = (re: RegExp) => re.exec(path)
  if (method === "GET" && path === "/providers") return json(200, { items: fxProviders, page: { limit: 50, offset: 0, total: fxProviders.length } })
  if (method === "POST" && path === "/providers") return json(200, { ...fxProviders[0], name: String(body.name ?? fxProviders[0].name) })
  if (m(/^\/providers\/[^/]+\/delete$/)) return json(200, { ok: true })
  if (m(/^\/providers\/[^/]+\/(test|models)$/)) return json(202, { job: fxJob("ai.provider_test", []), estimate: null })
  if (method === "POST" && path === "/analysis/estimate") return json(200, { estimate: body.provider_id === "prov_cloud" ? fxEstimateCloud : fxEstimateLocal })
  if (method === "POST" && path === "/analysis/explain")
    return json(202, { job: fxJob("ai.explain", [{ kind: "analysis", id: fxAnalysis.id }], String(body.investigation_id ?? "")), estimate: null })
  if (method === "GET" && m(/^\/analysis\/an_/)) return json(200, { ...fxAnalysis, investigation_id: fxAnalysis.investigation_id })
  if (method === "GET" && path === "/intelligence/providers") return json(200, { items: fxIntelProviders, page: { limit: 50, offset: 0, total: 2 } })
  if (m(/^\/intelligence\/providers\/[^/]+\/config$/)) return json(200, { ok: true })
  if (method === "POST" && path === "/analysis/research") return json(202, { job: fxJob("intel.research", [{ kind: "research", id: fxResearch.id }]), estimate: null })
  if (method === "GET" && m(/^\/analysis\/research\//)) return json(200, fxResearch)
  if (method === "GET" && m(/^\/intelligence\/sources\//)) return json(200, fxSources[0])
  if (method === "POST" && path === "/analysis/static") return json(202, { job: fxJob("static.basic", [{ kind: "analysis", id: "an_fxstatic" }]), estimate: null })
  if (method === "GET" && m(/^\/artifacts\/[^/]+\/static$/)) return json(200, fxStatic)
  if (method === "GET" && m(/^\/artifacts\/[^/]+\/strings$/)) {
    const q = (query.get("q") ?? "").toLowerCase()
    const kind = query.get("kind") ?? ""
    const items = fxStrings.filter((s) => (!q || s.value.toLowerCase().includes(q)) && (!kind || s.kind === kind))
    return json(200, { items, page: { limit: 100, offset: 0, total: items.length } })
  }
  if (method === "GET" && m(/^\/artifacts\/[^/]+\/imports$/)) return json(200, { items: fxImports, page: { limit: 100, offset: 0, total: fxImports.length } })
  if (method === "GET" && m(/^\/artifacts\/[^/]+\/capabilities$/)) return json(200, { items: fxCapabilities })
  if (method === "GET" && path === "/tools") return json(200, { items: fxTools })
  if (m(/^\/tools\/[^/]+\/config$/)) return json(200, { ok: true })
  if (m(/^\/tools\/[^/]+\/test$/)) return json(202, { job: fxJob("static.tool_test", []), estimate: null })
  if (method === "GET" && path === "/rule-proposals") return json(200, { items: [fxProposal, fxExpiredProposal, fxInvalidProposal], page: { limit: 200, offset: 0, total: 3 } })
  if (method === "POST" && path === "/rule-proposals") return json(201, fxProposal)
  if (m(/^\/rule-proposals\/[^/]+\/preview$/)) return json(200, { preview: fxPreview })
  if (m(/^\/rule-proposals\/[^/]+\/(accept|reject)$/)) return json(200, { ...fxProposal, status: path.endsWith("accept") ? "accepted" : "rejected" })
  if (method === "GET" && path === "/rule-exceptions") return json(200, { items: fxExceptions, page: { limit: 50, offset: 0, total: 1 } })
  if (m(/^\/rules\/[^/]+\/rollback$/)) return json(200, { ok: true })
  if (method === "POST" && path === "/approvals" && FIXTURE_ACTIONS.has(String(body.action))) {
    if (body.confirm !== true) return json(422, { error: { code: "validation_failed", message: "confirm must be true", request_id: "req_fixture" } })
    return json(201, {
      approval: {
        id: `apv_fx${Date.now()}`,
        action: body.action,
        status: "active",
        binding_digest: "c".repeat(64),
        binding: {},
        preview: body.params ?? {},
        scope: null,
        created_at: iso(),
        expires_at: iso(Date.now() + 300_000),
        consumed_at: null,
      },
    })
  }
  const jm = m(/^\/jobs\/(job_fx\d+)(\/events|\/cancel)?$/)
  if (jm) {
    const fx = jobs.get(jm[1])
    if (!fx) return json(404, { error: { code: "not_found", message: "job not found", request_id: "req_fixture" } })
    if (jm[2] === "/cancel") {
      fx.cancelled = true
      return json(200, { ...fx.job, state: "cancelled" })
    }
    // No SSE for fixture jobs: exercises the polling fallback.
    if (jm[2] === "/events" && accept.includes("text/event-stream")) return json(429, { error: { code: "rate_limited", message: "fixture: no streams", request_id: "req_fixture" } })
    if (jm[2] === "/events") {
      const after = Number(query.get("after") ?? 0)
      const evs = events(fx).filter((e) => e.seq > after)
      const all = events(fx)
      return json(200, { items: evs, page: { limit: 200, offset: 0, total: null }, after, next_after: all.length, job: { id: fx.job.id, state: fx.cancelled ? "cancelled" : "completed", stage: "done", progress: null }, terminal: true })
    }
    return json(200, finished(fx))
  }
  return null
}

export function installFixtureTransport() {
  const real: FetchLike = (u, i) => fetch(u, i)
  const fx: FetchLike = async (url, init) => {
    const u = new URL(url, location.origin)
    const path = u.pathname.replace(/^\/api\/v1/, "")
    const headers = new Headers(init.headers)
    let body: Record<string, unknown> = {}
    try {
      body = typeof init.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : {}
    } catch {
      body = {}
    }
    const method = init.method ?? "GET"
    const answer = route(method, path, u.searchParams, body, headers.get("Accept") ?? "")
    if (answer) return answer
    // Fixture explain jobs belong to real investigations: merge them into the real job list so analyses show up.
    const inv = u.searchParams.get("investigation_id")
    if (method === "GET" && path === "/jobs" && inv) {
      const r = await real(url, init)
      if (!r.ok) return r
      const page = (await r.json()) as { items: Job[]; page: unknown }
      const mine = [...jobs.values()].filter((j) => j.job.investigation_id === inv).map(finished)
      return json(200, { ...page, items: [...mine, ...page.items] })
    }
    return real(url, init)
  }
  setV1Client(new V1Client({ token: readToken(), fetch: fx }))
}
