// DEV-ONLY fixture transport. Loaded exclusively through the `import.meta.env.DEV && ?fixtures` guard in App.tsx,
// so production builds never contain it. It answers AI, intel, rules and static endpoints, plus the read-only deep,
// sandbox and history endpoints, with synthetic data whose shapes were captured from the real backends (see
// ../../__fixtures__/captured/contract.ts and contract2.ts) and forwards everything else (the real foundation:
// investigations, evidence, jobs, settings, audit, approvals for other actions, and every pass-2 write) to the server.
import { readToken, setV1Client, V1Client, type FetchLike } from "@/lib/v1/client"
import type { Job } from "@/lib/v1/types"
import { contract } from "@/features/__fixtures__/captured/contract"
import { contract2 } from "@/features/__fixtures__/captured/contract2"
import { fxAnalyses, fxCompareJob, fxEstimateCloud, fxEstimateCompare, fxEstimateLocal, fxProviders } from "@/features/analysis/__fixtures__/analysis"
import { fxIntelApprovalNeeded, fxIntelProviders, fxResearch, fxSources } from "@/features/research/__fixtures__/research"
import { fxAcceptResult, fxExceptions, fxExpiredProposal, fxPreview, fxProposal, fxRollbackResult, fxUnsupportedProposal } from "@/features/rules/__fixtures__/rules"
import { fxArtifact, fxCapabilities, fxImports, fxStatic, fxStrings, fxTools } from "@/features/static/__fixtures__/static"

const FIXTURE_ACTIONS = new Set(["ai.cloud_transfer", "intel.lookup", "rules.accept", "rules.rollback"])

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", "X-Request-Id": "req_fixture" } })
const err = (status: number, code: string, message: string, details?: unknown) => json(status, { error: { code, message, request_id: "req_fixture", details } })
const iso = (ms = Date.now()) => new Date(ms).toISOString()
const page = <T,>(items: T[]) => ({ items, page: { limit: 200, offset: 0, total: items.length } })

/** Read-only deep/sandbox/history routes answered from the pass-2 capture. */
const PASS2_GETS: [RegExp, string][] = [
  [/^\/deep\/tools$/, "deep_tools"],
  [/^\/artifacts\/[^/]+\/functions$/, "deep_functions"],
  [/^\/artifacts\/[^/]+\/functions\/[^/]+$/, "deep_function"],
  [/^\/decompilations\/[^/]+$/, "deep_decompilation"],
  [/^\/references$/, "deep_references"],
  [/^\/comparisons$/, "deep_comparisons"],
  [/^\/sandbox\/status$/, "sbx_status"],
  [/^\/sandbox\/backends$/, "sbx_backends"],
  [/^\/sandbox\/sessions$/, "sbx_sessions"],
  [/^\/sandbox\/sessions\/[^/]+$/, "sbxmock_session_stopped"],
  [/^\/sandbox\/sessions\/[^/]+\/events$/, "sbxmock_events"],
  [/^\/sandbox\/sessions\/[^/]+\/report$/, "sbxmock_report"],
  [/^\/investigations\/[^/]+\/timeline$/, "hist_timeline"],
  [/^\/investigations\/[^/]+\/history$/, "hist_history_after"],
  [/^\/investigations\/[^/]+\/graph$/, "hist_graph"],
  [/^\/baselines$/, "hist_baselines"],
  [/^\/baselines\/[^/]+\/items$/, "hist_baseline_items"],
  [/^\/watchlists$/, "hist_watchlists"],
  [/^\/watchlists\/hits$/, "hist_watch_hits"],
  [/^\/detectors\/health$/, "hist_health"],
  [/^\/storage$/, "hist_storage"],
  [/^\/fp-reviews$/, "hist_fp_list"],
]

interface FxJob {
  job: Job
  refs: { kind: string; id: string }[]
  result: unknown
  cancelled: boolean
}

const jobs = new Map<string, FxJob>()
let seq = 0

function fxJob(type: string, refs: { kind: string; id: string }[], investigationId: string | null = null, result: unknown = {}): Job {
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
  jobs.set(id, { job, refs, result, cancelled: false })
  return job
}

function finished(fx: FxJob): Job {
  const state = fx.cancelled ? "cancelled" : "completed"
  return { ...fx.job, state, stage: "done", progress: null, result_refs: fx.cancelled ? [] : fx.refs, finished_at: iso(), result: fx.cancelled ? null : fx.result }
}

function events(fx: FxJob) {
  const at = iso()
  const evs = [
    { seq: 1, at, type: "state", data: { state: "running" } },
    { seq: 2, at, type: "stage", data: { stage: "fixture", progress: null, message: "Synthetic stage (dev fixtures)" } },
    ...(fx.cancelled ? [] : fx.refs.map((r, i) => ({ seq: 3 + i, at, type: "result_ref", data: r }))),
  ]
  evs.push({ seq: evs.length + 1, at, type: "state", data: { state: fx.cancelled ? "cancelled" : "completed" } })
  return evs
}

const analysisById = (id: string) => fxAnalyses.find((a) => a.id === id)

function route(method: string, path: string, query: URLSearchParams, body: Record<string, unknown>, accept: string): Response | null {
  const m = (re: RegExp) => re.exec(path)
  // ---- AI
  if (method === "GET" && path === "/providers") return json(200, page(fxProviders))
  if (method === "POST" && path === "/providers") return json(body.id ? 200 : 201, { ...fxProviders[0], name: String(body.name ?? fxProviders[0].name), notes: [] })
  if (m(/^\/providers\/[^/]+\/delete$/)) return json(200, { id: path.split("/")[2], deleted: true })
  if (method === "GET" && m(/^\/providers\/[^/]+\/models$/))
    return json(200, { provider_id: path.split("/")[2], items: ["fixture-model-a", "fixture-model-b"], discovered_at: "2026-01-01T00:00:00Z", stale: true })
  if (method === "POST" && m(/^\/providers\/[^/]+\/models$/))
    return json(202, { job: fxJob("ai.models", [], null, { provider_id: path.split("/")[2], models: ["fixture-model-a", "fixture-model-b"], skipped_invalid: [], default_model_listed: false }), estimate: null })
  if (m(/^\/providers\/[^/]+\/test$/))
    return json(202, { job: fxJob("ai.test", [], null, { provider_id: path.split("/")[2], ok: true, reason: null, message: "provider reachable (fixture)", latency_ms: 12, models_listed: 1 }), estimate: null })
  if (method === "POST" && path === "/analysis/estimate") {
    if (body.operation === "compare") return json(200, { estimate: fxEstimateCompare })
    const cloud = fxProviders.find((p) => p.id === body.provider_id)?.locality === "cloud"
    return json(200, { estimate: cloud ? fxEstimateCloud : fxEstimateLocal })
  }
  if (method === "POST" && path === "/analysis/explain") {
    const cloud = fxProviders.find((p) => p.id === body.provider_id)?.locality === "cloud"
    if (cloud && !body.approval_id) return err(403, "approval_required", "cloud providers need an ai.cloud_transfer approval for this exact payload", { action: "ai.cloud_transfer", approval_request: fxEstimateCloud.approval_request })
    const an = fxAnalyses.find((a) => a.kind === "ai.explain")!
    return json(202, { job: fxJob("ai.explain", [{ kind: "analysis", id: an.id }], String(body.investigation_id ?? ""), { analysis_id: an.id, cached: false, status: "completed" }), estimate: fxEstimateLocal })
  }
  if (method === "POST" && path === "/analysis/compare-models")
    return json(202, { job: fxJob("ai.compare", fxCompareJob.result_refs, String(body.investigation_id ?? ""), fxCompareJob.result), estimate: { targets: fxEstimateCompare.targets } })
  if (method === "GET" && path === "/analysis") return json(200, page(fxAnalyses))
  if (method === "GET" && m(/^\/analysis\/an_/)) return analysisById(path.split("/")[2]) ? json(200, analysisById(path.split("/")[2])) : err(404, "not_found", "AI analysis not found")
  if (m(/^\/investigations\/[^/]+\/chat$/)) {
    if (method === "GET") return json(200, contract.ai_chat_list.body)
    return json(202, { job: fxJob("ai.chat", [], null), estimate: fxEstimateLocal, message_id: "aimsg_fixture" })
  }
  if (method === "GET" && path === "/usage") return json(200, contract.ai_usage.body)
  // ---- intel
  if (method === "GET" && path === "/intelligence/providers") return json(200, page(fxIntelProviders))
  if (m(/^\/intelligence\/providers\/[^/]+\/config$/)) return json(200, fxIntelProviders.find((p) => p.id === path.split("/")[3]) ?? fxIntelProviders[0])
  if (method === "POST" && path === "/analysis/research") {
    if (!body.approval_id) return err(403, "approval_required", "remote intelligence lookups need an intel.lookup approval", { ...fxIntelApprovalNeeded, target: { investigation_id: body.investigation_id }, params: { indicators: body.indicators, providers: body.providers } })
    return json(202, { job: fxJob("intel.research", [{ kind: "research", id: fxResearch.id }]), estimate: null, research_id: fxResearch.id })
  }
  if (method === "GET" && m(/^\/analysis\/research\//)) return json(200, fxResearch)
  if (method === "GET" && m(/^\/intelligence\/sources\//)) return json(200, fxSources[0])
  // ---- static (ledger §8 until the static package contract is captured)
  if (method === "POST" && path === "/artifacts") return json(201, { ...fxArtifact, path: String(body.path ?? fxArtifact.path) })
  if (method === "GET" && m(/^\/artifacts\/art_[^/]+$/)) return json(200, fxArtifact)
  if (method === "POST" && path === "/analysis/static") return json(202, { job: fxJob("static.basic", [{ kind: "analysis", id: "an_fxstatic" }]), estimate: null })
  if (method === "GET" && m(/^\/artifacts\/[^/]+\/static$/)) return json(200, fxStatic)
  if (method === "GET" && m(/^\/artifacts\/[^/]+\/strings$/)) {
    const q = (query.get("q") ?? "").toLowerCase()
    const kind = query.get("kind") ?? ""
    return json(200, page(fxStrings.filter((s) => (!q || s.value.toLowerCase().includes(q)) && (!kind || s.kind === kind))))
  }
  if (method === "GET" && m(/^\/artifacts\/[^/]+\/imports$/)) return json(200, page(fxImports))
  if (method === "GET" && m(/^\/artifacts\/[^/]+\/capabilities$/)) return json(200, { items: fxCapabilities })
  if (method === "GET" && path === "/tools") return json(200, { items: fxTools })
  if (m(/^\/tools\/[^/]+\/config$/)) return json(200, fxTools[0])
  if (m(/^\/tools\/[^/]+\/test$/)) return json(202, { job: fxJob("static.tool_test", []), estimate: null })
  // ---- rules
  if (method === "GET" && path === "/rule-proposals") return json(200, page([fxProposal, fxExpiredProposal, fxUnsupportedProposal]))
  if (method === "POST" && path === "/rule-proposals") return json(201, fxProposal)
  if (m(/^\/rule-proposals\/[^/]+\/preview$/)) return json(200, { preview: fxPreview })
  if (m(/^\/rule-proposals\/[^/]+\/accept$/)) return body.approval_id ? json(200, fxAcceptResult) : err(403, "approval_required", "this action needs a rules.accept approval", { action: "rules.accept" })
  if (m(/^\/rule-proposals\/[^/]+\/reject$/)) return json(200, { ...fxProposal, status: "rejected" })
  if (method === "GET" && path === "/rule-exceptions") return json(200, page(fxExceptions))
  if (m(/^\/rules\/[^/]+\/rollback$/)) return json(200, fxRollbackResult)
  // ---- approvals for fixture-answered actions
  if (method === "POST" && path === "/approvals" && FIXTURE_ACTIONS.has(String(body.action))) {
    if (body.confirm !== true) return err(422, "validation_failed", "confirm must be true")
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
  if (method === "GET") for (const [re, name] of PASS2_GETS) if (re.test(path)) return json(200, contract2[name].body)
  // ---- fixture jobs (no SSE, so the polling fallback is exercised)
  const jm = m(/^\/jobs\/(job_fx\d+)(\/events|\/cancel)?$/)
  if (jm) {
    const fx = jobs.get(jm[1])
    if (!fx) return err(404, "not_found", "job not found")
    if (jm[2] === "/cancel") {
      fx.cancelled = true
      return json(200, { ...fx.job, state: "cancelled" })
    }
    if (jm[2] === "/events" && accept.includes("text/event-stream")) return err(429, "rate_limited", "fixture: no streams")
    if (jm[2] === "/events") {
      const after = Number(query.get("after") ?? 0)
      const all = events(fx)
      return json(200, { items: all.filter((e) => e.seq > after), page: { limit: 200, offset: 0, total: null }, after, next_after: all.length, job: { id: fx.job.id, state: fx.cancelled ? "cancelled" : "completed", stage: "done", progress: null }, terminal: true })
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
    // Fixture jobs belong to real investigations: merge them into the real job list.
    const inv = u.searchParams.get("investigation_id")
    if (method === "GET" && path === "/jobs" && inv) {
      const r = await real(url, init)
      if (!r.ok) return r
      const list = (await r.json()) as { items: Job[]; page: unknown }
      const mine = [...jobs.values()].filter((j) => j.job.investigation_id === inv).map(finished)
      return json(200, { ...list, items: [...mine, ...list.items] })
    }
    return real(url, init)
  }
  setV1Client(new V1Client({ token: readToken(), fetch: fx }))
}
