// Pass 2 (deep analysis, sandbox, history): every response captured from AppEnv(DEFAULT_PACKAGES) with the backend
// test fakes must pass the client validators; the sandbox Start control stays disabled while execution is unavailable;
// exports are saved through a Blob and never inserted as HTML; pseudocode renders as escaped text; and approval drafts
// are the server's `approval_request` verbatim.
import { describe, expect, test } from "bun:test"
import { renderToStaticMarkup } from "react-dom/server"
import { parseErrorEnvelope } from "@/lib/v1/errors"
import {
  aiReplayBody,
  approvalRequestOf,
  approveBaseline,
  ApprovalBoundaryError,
  cleanupSandboxSession,
  draftSandboxCleanup,
  draftSandboxStart,
  exportRaw,
  issueApproval,
  requestBaselineApproval,
  requestCleanupApproval,
  requestRawExportApproval,
  serverApprovalDraft,
  startSandboxSession,
  storageCleanup,
  userConfirmed,
} from "@/lib/v1/approvals"
import { discoverModels, getProviderModels } from "@/lib/v1/api"
import { fakeClient, jobJson, jsonResponse } from "@/lib/v1/testkit"
import * as T from "@/lib/v1/types"
import { arr, parse, type Check } from "@/lib/v1/validate"
import { contract2 } from "./__fixtures__/captured/contract2"
import { fxEstimateCloud, fxEstimateLocal } from "./analysis/__fixtures__/analysis"
import { FunctionPseudocode, PSEUDOCODE_LABEL } from "./deep/DeepPanel"
import { ComparisonView, SIMILARITY_NOTE } from "./deep/References"
import { shareRequest, sharedPseudocode, SHARE_PSEUDOCODE_CAP } from "./deep/share"
import { downloadExport, safeFilename, type DownloadEnv } from "./history/download"
import { GraphView } from "./history/GraphTab"
import { HistoryView } from "./history/HistoryTab"
import { relationText, sandboxReports } from "./history/logic"
import { ExportResultView, ReplayView } from "./history/replay"
import { CORRELATION_NOTE, TimelineView } from "./history/TimelineTab"
import { sandboxStartGate } from "./sandbox/gate"
import { BackendCard, StatusPanel } from "./sandbox/SandboxView"
import { QUIET_NOT_CLEAN, ReportView } from "./sandbox/session"

const C = (c: Check<unknown>) => c
const body = (name: string) => {
  const r = contract2[name]
  if (!r) throw new Error(`missing capture ${name}`)
  return r.body
}
const html = (node: React.ReactNode) => renderToStaticMarkup(<>{node}</>)

function assertInert(markup: string) {
  expect(markup).not.toMatch(/<script/i)
  expect(markup).not.toMatch(/<img/i)
  expect(markup).not.toMatch(/<iframe/i)
  expect(markup).not.toMatch(/<link/i)
  expect(markup).not.toMatch(/<meta/i)
  expect(markup).not.toMatch(/<style/i)
  expect(markup).not.toMatch(/<[a-z][^>]*\son[a-z]+=/i)
  expect(markup).not.toMatch(/<[a-z][^>]*\ssrc=/i)
  expect(markup).not.toMatch(/<a /i)
}

/** Which validator each captured success response must pass. */
const CHECKS: Record<string, Check<unknown>> = {
  ai_explain: C(T.accepted),
  ai_provider_local: C(T.aiProvider),
  features: C(T.features),
  inv_art_create: C(T.investigation),
  inv_proc_create: C(T.investigation),
  inv_art_evidence: C(T.paged(T.evidence)),
  inv_proc_evidence: C(T.paged(T.evidence)),
  // deep
  deep_artifact: C(T.artifact),
  deep_compare_accepted: C(T.accepted),
  deep_decompile_accepted: C(T.accepted),
  deep_ref_decompile: C(T.accepted),
  deep_ref_static: C(T.accepted),
  deep_static_accepted: C(T.accepted),
  deep_tool_test_accepted: C(T.accepted),
  deep_comparison: C(T.comparison),
  deep_comparisons: C(T.items(T.comparison)),
  deep_decompilation: C(T.decompilation),
  deep_decompile_job: C(T.job),
  deep_function: C(T.functionDetail),
  deep_functions: C(T.functionsPage),
  deep_functions_injection: C(T.functionsPage),
  deep_functions_search: C(T.functionsPage),
  deep_reference: C(T.reference),
  deep_reference_get: C(T.reference),
  deep_references: C(T.items(T.reference)),
  deep_share_metadata: C(T.shareResult),
  deep_share_pseudocode: C(T.shareResult),
  deep_tool_config: C(T.deepTool),
  deep_tools: C(T.items(T.deepTool)),
  deep_tools_unconfigured: C(T.items(T.deepTool)),
  // sandbox
  sbx_backends: C(T.items(T.sandboxBackend)),
  sbx_status: C(T.sandboxStatus),
  sbx_preflight: C(T.preflightEnvelope),
  sbx_preflight_get: C(T.preflightEnvelope),
  sbxmock_preflight: C(T.preflightEnvelope),
  sbx_session_create: C(T.sandboxSession),
  sbx_session_get: C(T.sandboxSession),
  sbx_cleanup: C(T.sandboxSession),
  sbxmock_session: C(T.sandboxSession),
  sbxmock_session_stopped: C(T.sandboxSession),
  sbxmock_start: C(T.sandboxSession),
  sbxmock_stop: C(T.sandboxSession),
  sbx_sessions: C(T.paged(T.sandboxSession)),
  sbx_events: C(T.sandboxEventsPage),
  sbxmock_events: C(T.sandboxEventsPage),
  sbx_report_final: C(T.sandboxReportEnvelope),
  sbx_report_provisional: C(T.sandboxReportEnvelope),
  sbxmock_report: C(T.sandboxReportEnvelope),
  sbxmock_report_running: C(T.sandboxReportEnvelope),
  sbx_cleanup_approval: C(T.approvalEnvelope),
  sbxmock_start_approval: C(T.approvalEnvelope),
  // history
  hist_timeline: C(T.timeline),
  hist_timeline_art: C(T.timeline),
  hist_history: C(T.history),
  hist_history_after: C(T.history),
  hist_history_art: C(T.history),
  hist_graph: C(T.graph),
  hist_graph_small: C(T.graph),
  hist_baselines: C(T.paged(T.baseline)),
  hist_baseline_create: C(T.baseline),
  hist_baseline_get: C(T.baseline),
  hist_baseline_approve: C(T.baseline),
  hist_baseline_items: C(T.paged(T.baselineItem)),
  hist_baseline_compare: C(T.baselineComparison),
  hist_baseline_approval: C(T.approvalEnvelope),
  hist_replay_rules_accepted: C(T.replayAccepted),
  hist_replay_ai_accepted: C(T.replayAccepted),
  hist_replay_rules: C(T.replay),
  hist_replay_ai: C(T.replay),
  hist_export_md: C(T.exportResult),
  hist_export_json: C(T.exportResult),
  hist_export_html: C(T.exportResult),
  hist_export_raw: C(T.exportResult),
  hist_export_raw_approval: C(T.approvalEnvelope),
  hist_watchlists: C(T.paged(T.watchlist)),
  hist_watch_create: C(T.watchlist),
  hist_watch_delete: C(T.watchlist),
  hist_watch_hits: C(T.watchHitsPage),
  hist_fp_create: C(T.fpReview),
  hist_fp_list: C(T.paged(T.fpReview)),
  hist_health: C(T.detectorHealth),
  hist_storage: C(T.storage),
  hist_cleanup: C(T.cleanupResult),
  hist_cleanup_approval: C(T.approvalEnvelope),
}

describe("captured deep, sandbox and history responses pass the client validators", () => {
  for (const [name, r] of Object.entries(contract2)) {
    if (r.status >= 400) continue
    test(name, () => {
      const check = CHECKS[name]
      expect(check).toBeDefined()
      parse(check, r.body)
    })
  }

  test("replay comparisons parse with their mode-specific validators", () => {
    const rules = parse(T.replay, body("hist_replay_rules"))
    expect(parse(T.replayRulesComparison, rules.comparison).all_same).toBe(true)
    expect(parse(arr(T.replayRulesResult), rules.replayed?.results)).toHaveLength(1)
    const ai = parse(T.replay, body("hist_replay_ai"))
    expect(parse(T.replayAiComparison, ai.comparison).verdict_same).not.toBeNull()
  })

  test("the investigation's sandbox.report evidence parses as a report", () => {
    const ev = parse(T.paged(T.evidence), body("inv_art_evidence")).items
    expect(sandboxReports(ev)).toHaveLength(1)
  })
})

describe("captured error answers", () => {
  const err = (name: string) => parseErrorEnvelope(contract2[name].status, body(name), null)
  test("all use the foundation envelope", () => {
    for (const [name, r] of Object.entries(contract2)) if (r.status >= 400) expect(err(name).code).not.toBe("http_error")
  })
  test("decompile and compare without static analysis explain the next step", () => {
    expect(err("deep_decompile_needs_static").reason).toBe("static_analysis_required")
    expect(err("deep_compare_needs_static").reason).toBe("static_analysis_required")
  })
  test("sandbox start is refused with the server's execution reason", () => {
    const e = err("sbx_start_unavailable")
    expect(e.code).toBe("feature_unavailable")
    expect(e.details?.feature).toBe("sandbox.execution")
  })
  test("code transfer with an approval is refused", () => {
    expect(err("deep_share_with_approval").code).toBe("feature_unavailable")
  })
  test("history approval_required answers carry a valid approval_request; other errors do not", () => {
    for (const n of ["hist_baseline_approve_required", "hist_export_raw_required", "hist_cleanup_required"]) expect(approvalRequestOf(err(n))).not.toBeNull()
    expect(approvalRequestOf(err("sbx_start_unavailable"))).toBeNull()
  })
})

describe("sandbox Start control", () => {
  const status = parse(T.sandboxStatus, body("sbx_status"))
  const session = parse(T.sandboxSession, body("sbx_session_get"))
  test("captured status: execution unavailable, so Start is disabled with the server's reason", () => {
    expect(status.execution.available).toBe(false)
    const g = sandboxStartGate(status, session)
    expect(g.enabled).toBe(false)
    expect(g.reason).toBe(status.execution.reason)
  })
  test("nothing overrides unavailable execution: not a ready session, not an enabled backend", () => {
    const g = sandboxStartGate(status, { ...session, state: "awaiting_approval", execution_enabled: true })
    expect(g).toEqual({ enabled: false, reason: status.execution.reason! })
  })
  test("missing status or session keeps it disabled", () => {
    expect(sandboxStartGate(null, session).enabled).toBe(false)
    expect(sandboxStartGate({ ...status, execution: { available: true, reason: null } }, null).enabled).toBe(false)
  })
  test("even with execution available, only an awaiting_approval session without unreconciled sessions qualifies", () => {
    const on = { ...status, execution: { available: true, reason: null } }
    expect(sandboxStartGate(on, { state: "awaiting_approval", execution_enabled: true }).enabled).toBe(true)
    expect(sandboxStartGate(on, { state: "prepared", execution_enabled: true }).enabled).toBe(false)
    expect(sandboxStartGate(on, { state: "awaiting_approval", execution_enabled: false }).enabled).toBe(false)
    expect(sandboxStartGate({ ...on, sessions: { ...on.sessions, unreconciled: ["sbx_x"] } }, { state: "awaiting_approval", execution_enabled: true }).enabled).toBe(false)
  })
  test("start and cleanup refuse without confirmation and a matching approval", async () => {
    const { client, calls } = fakeClient(() => jsonResponse(200, body("sbx_cleanup")))
    await expect(startSandboxSession(session.id, { approval: null, confirmation: userConfirmed() }, client)).rejects.toBeInstanceOf(ApprovalBoundaryError)
    await expect(cleanupSandboxSession(session.id, { preserveEvents: true, approval: null, confirmation: null }, client)).rejects.toBeInstanceOf(ApprovalBoundaryError)
    expect(calls).toHaveLength(0)
  })
  test("status and backend cards never claim containment", () => {
    const m = html(
      <>
        <StatusPanel s={status} />
        {parse(T.items(T.sandboxBackend), body("sbx_backends")).items.map((b) => (
          <BackendCard key={b.id} b={b} />
        ))}
      </>,
    )
    assertInert(m)
    expect(m).toContain("Sample execution is unavailable")
    expect(m).toContain("not verified")
    expect(m).toContain("not VM-equivalent")
    expect(m).not.toMatch(/\bcontained\b|containment verified/i)
  })
})

describe("sandbox report", () => {
  test("quiet is never clean; gaps and coverage are shown", () => {
    const r = parse(T.sandboxReportEnvelope, body("sbxmock_report")).report
    const m = html(<ReportView report={r} />)
    assertInert(m)
    expect(m).toContain(QUIET_NOT_CLEAN)
    expect(m).toContain("Coverage gaps")
    expect(m).toContain("partial visibility")
    expect(m).toContain(r.escalation.recommendation.replace(/'/g, "&#x27;"))
  })
})

describe("export download", () => {
  const exp = parse(T.exportResult, body("hist_export_html"))
  function fakeEnv() {
    const blobs: Blob[] = []
    const anchors: { href: string; download: string; rel: string; clicked: number; innerHTML?: string }[] = []
    const revoked: string[] = []
    const env: DownloadEnv = {
      createAnchor: () => {
        const a = { href: "", download: "", rel: "", clicked: 0, click() {
          this.clicked++
        } }
        anchors.push(a)
        return a
      },
      createObjectURL: (b) => {
        blobs.push(b)
        return `blob:test/${blobs.length}`
      },
      revokeObjectURL: (u) => revoked.push(u),
    }
    return { env, blobs, anchors, revoked }
  }

  test("saves through a Blob URL and a download attribute, never as rendered HTML", async () => {
    expect(exp.content).toMatch(/<html/i)
    const f = fakeEnv()
    const name = downloadExport(exp, "html", f.env)
    expect(f.blobs).toHaveLength(1)
    expect(f.blobs[0].type).toBe("application/octet-stream")
    expect(await f.blobs[0].text()).toBe(exp.content)
    expect(f.anchors).toHaveLength(1)
    expect(f.anchors[0].href).toBe("blob:test/1")
    expect(f.anchors[0].download).toBe(name)
    expect(f.anchors[0].clicked).toBe(1)
    expect(f.anchors[0].innerHTML).toBeUndefined()
    const tick = Promise.withResolvers<void>()
    setTimeout(tick.resolve, 5)
    await tick.promise
    expect(f.revoked).toEqual(["blob:test/1"])
  })

  test("filenames are reduced to a plain local name with the requested extension", () => {
    expect(safeFilename(exp.filename, "html")).toMatch(/^[A-Za-z0-9._-]+\.html$/)
    expect(safeFilename("..\\..\\evil<script>.exe", "md")).toBe("evil_script_.md")
    expect(safeFilename("", "json")).toBe("sentinel-report.json")
  })

  test("the export preview shows HTML source as escaped text only", () => {
    const m = html(<ExportResultView exp={exp} format="html" onDownload={() => {}} />)
    assertInert(m)
    expect(m).toContain("&lt;!DOCTYPE html&gt;")
    expect(m).toContain("not displayed here")
  })
})

describe("deep analysis", () => {
  test("pseudocode renders as escaped plain text with the untrusted label", () => {
    const f = parse(T.functionDetail, body("deep_function"))
    const hostile = { ...f, pseudocode: '<script>alert(1)</script><img src=x onerror="alert(2)">\nvoid FUN_1(void) { return; }' }
    const m = html(<FunctionPseudocode f={hostile} />)
    assertInert(m)
    expect(m).toContain("&lt;script&gt;alert(1)&lt;/script&gt;")
    expect(m).toContain("&lt;img src=x onerror=")
    expect(m).toContain(PSEUDOCODE_LABEL.replace(/'/g, "&#x27;"))
    expect(m).toContain("<pre")
  })

  test("a function without pseudocode says so", () => {
    const f = parse(T.functionDetail, body("deep_function"))
    expect(html(<FunctionPseudocode f={{ ...f, pseudocode: null }} />)).toContain("No pseudocode was stored")
  })

  test("share requests carry metadata ids, pseudocode only for ticked selected functions, and never an approval", () => {
    const r = shareRequest("inv_1", "art_1", ["fn_a", "fn_b", "fn_a"], new Set(["fn_b", "fn_not_selected"]))
    expect(r).toEqual({ investigation_id: "inv_1", artifact_id: "art_1", function_ids: ["fn_a", "fn_b"], include_pseudocode: ["fn_b"] })
    const meta = shareRequest("inv_1", "art_1", ["fn_a"], new Set())
    expect(meta).toEqual({ investigation_id: "inv_1", artifact_id: "art_1", function_ids: ["fn_a"] })
    expect(JSON.stringify(meta)).not.toContain("approval")
    expect(typeof shareRequest("inv_1", "art_1", [], new Set())).toBe("string")
    expect(typeof shareRequest("inv_1", "art_1", Array.from({ length: 11 }, (_, i) => `f${i}`), new Set(Array.from({ length: 11 }, (_, i) => `f${i}`)))).toBe("string")
    expect(sharedPseudocode("x".repeat(SHARE_PSEUDOCODE_CAP + 5))).toEqual({ text: "x".repeat(SHARE_PSEUDOCODE_CAP), truncated: true })
  })

  test("comparison view: comparability with reasons, explicit denominator, and the similarity disclaimer", () => {
    const c = parse(T.comparison, body("deep_comparison"))
    const m = html(<ComparisonView c={c} referenceName="Fixture App" />)
    assertInert(m)
    expect(m).toContain(SIMILARITY_NOTE)
    expect(m).toContain(`${c.metrics.functions?.matched} of ${c.metrics.functions?.denominator} distinct functions`)
    expect(m).toContain("Security-relevant changes")
    for (const r of c.reasons) expect(m).toContain(r.replace(/'/g, "&#x27;"))
    expect(m).not.toMatch(/malicious(ness)? (score|probability):/i)
  })
})

describe("history views", () => {
  test("timeline says correlation, not causation, and flags PID reuse", () => {
    const t = parse(T.timeline, body("hist_timeline"))
    const m = html(<TimelineView t={t} />)
    assertInert(m)
    expect(m).toContain(CORRELATION_NOTE)
    for (const i of t.items) expect(relationText(i)).not.toMatch(/caus/i)
    expect(t.items.some((i) => relationText(i).includes("same PID"))).toBe(true)
  })

  test("history shows versions, PID reuse, reviews and replays as text", () => {
    const m = html(<HistoryView h={parse(T.history, body("hist_history_after"))} />)
    assertInert(m)
    expect(m).toContain("PID reuse")
    expect(m).toContain("Replays")
  })

  test("graph is an adjacency list with provenance and certainty", () => {
    const g = parse(T.graph, body("hist_graph"))
    const m = html(<GraphView g={{ ...g, truncated: true }} />)
    assertInert(m)
    expect(m).toContain("The graph was cut")
    expect(m).toContain(g.edges[0].provenance.source)
    expect(m).toContain(g.edges[0].certainty)
  })

  test("rules replay result renders per-evidence comparison", () => {
    const m = html(<ReplayView r={parse(T.replay, body("hist_replay_rules"))} />)
    assertInert(m)
    expect(m).toContain("Nothing was executed")
    expect(m).toContain("observation.process")
  })
})

describe("approval drafts use the server approval_request verbatim", () => {
  const active = (name: string) => ({ ...parse(T.approvalEnvelope, body(name)).approval, expires_at: new Date(Date.now() + 60_000).toISOString() })

  test("baseline approval: probe without approval_id, issue the 403's request verbatim, approve with approval_id", async () => {
    const required = body("hist_baseline_approve_required") as { error: { details: { approval_request: Record<string, unknown> } } }
    const probe = fakeClient(() => jsonResponse(403, required))
    const req = await requestBaselineApproval("hbl_x", probe.client)
    expect(probe.calls[0].body).toEqual({})
    expect(req).toEqual(required.error.details.approval_request as never)
    const issue = fakeClient(() => jsonResponse(201, body("hist_baseline_approval")))
    await issueApproval(serverApprovalDraft(req), userConfirmed(), issue.client)
    expect(issue.calls[0].body).toEqual(required.error.details.approval_request)
    const approve = fakeClient(() => jsonResponse(200, body("hist_baseline_approve")))
    await approveBaseline("hbl_x", { approval: active("hist_baseline_approval"), confirmation: userConfirmed() }, approve.client)
    expect(approve.calls[0].body).toEqual({ approval_id: active("hist_baseline_approval").id })
    await expect(approveBaseline("hbl_x", { approval: active("hist_baseline_approval"), confirmation: null }, approve.client)).rejects.toBeInstanceOf(ApprovalBoundaryError)
  })

  test("raw export: the 403's request verbatim, then include_raw with approval_id", async () => {
    const required = body("hist_export_raw_required") as { error: { details: { approval_request: Record<string, unknown> } } }
    const probe = fakeClient(() => jsonResponse(403, required))
    const req = await requestRawExportApproval("inv_x", "json", probe.client)
    expect(probe.calls[0].body).toEqual({ format: "json", include_raw: true })
    const issue = fakeClient(() => jsonResponse(201, body("hist_export_raw_approval")))
    await issueApproval(serverApprovalDraft(req), userConfirmed(), issue.client)
    expect(issue.calls[0].body).toEqual(required.error.details.approval_request)
    const ex = fakeClient(() => jsonResponse(200, body("hist_export_raw")))
    const a = active("hist_export_raw_approval")
    await exportRaw("inv_x", "json", { approval: a, confirmation: userConfirmed() }, ex.client)
    expect(ex.calls[0].body).toEqual({ format: "json", include_raw: true, approval_id: a.id })
    await expect(exportRaw("inv_x", "json", { approval: active("hist_baseline_approval"), confirmation: userConfirmed() }, ex.client)).rejects.toBeInstanceOf(ApprovalBoundaryError)
  })

  test("storage cleanup: GET /storage and 403 requests are posted verbatim; the cleanup repeats the approved cutoff", async () => {
    const st = parse(T.storage, body("hist_storage"))
    const issue = fakeClient(() => jsonResponse(201, body("hist_cleanup_approval")))
    await issueApproval(serverApprovalDraft(st.cleanup.approval_request), userConfirmed(), issue.client)
    expect(issue.calls[0].body).toEqual((body("hist_storage") as { cleanup: { approval_request: unknown } }).cleanup.approval_request)
    const probe = fakeClient(() => jsonResponse(403, body("hist_cleanup_required")))
    const req = await requestCleanupApproval("2026-01-01", probe.client)
    expect(probe.calls[0].body).toEqual({ before: "2026-01-01" })
    const run = fakeClient(() => jsonResponse(200, body("hist_cleanup")))
    const a = active("hist_cleanup_approval")
    await storageCleanup({ request: req, approval: a, confirmation: userConfirmed() }, run.client)
    expect(run.calls[0].body).toEqual({ approval_id: a.id, before: req.params.before })
  })

  test("sandbox cleanup and start drafts match the documented binder inputs", async () => {
    const s = parse(T.sandboxSession, body("sbx_session_get"))
    expect(draftSandboxCleanup(s.id, true)).toEqual({ action: "sandbox.cleanup", target: { session_id: s.id }, params: { preserve_events: true } })
    expect(draftSandboxStart(s)).toEqual({ action: "sandbox.start", target: { session_id: s.id }, params: { duration_s: s.duration_s, timeout_behavior: s.timeout_behavior } })
    const run = fakeClient(() => jsonResponse(200, body("sbx_cleanup")))
    const a = active("sbx_cleanup_approval")
    await cleanupSandboxSession(s.id, { preserveEvents: true, approval: a, confirmation: userConfirmed() }, run.client)
    expect(run.calls[0].url).toContain(`/sandbox/sessions/${s.id}/cleanup`)
    expect(run.calls[0].body).toEqual({ approval_id: a.id, preserve_events: true })
  })

  test("AI replay takes the cloud parameters from the estimate's approval_request; local runs carry no approval", () => {
    const req = { investigation_id: "inv_x", provider_id: "other", model: "other-model", mode: "quick" as const }
    const a = { ...active("hist_baseline_approval"), action: "ai.cloud_transfer" }
    const cloud = aiReplayBody(req, fxEstimateCloud, a)
    const p = fxEstimateCloud.approval_request!.params
    expect(cloud).toEqual({ mode: "ai", provider_id: p.provider_id as string, model: p.model as string, ai_mode: p.mode as "quick", budget: p.budget as never, approval_id: a.id })
    expect(aiReplayBody(req, fxEstimateLocal, null).approval_id).toBeUndefined()
    expect(() => aiReplayBody(req, fxEstimateCloud, null)).toThrow()
  })
})

describe("AI model discovery (QA-24)", () => {
  test("Discover models POSTs an empty body and expects a 202 job; the stored list is a GET", async () => {
    const post = fakeClient(() => jsonResponse(202, { job: jobJson({ type: "ai.models", investigation_id: null }), estimate: null }))
    const r = await discoverModels("aip_1", post.client)
    expect(post.calls[0].method).toBe("POST")
    expect(post.calls[0].url).toContain("/providers/aip_1/models")
    expect(post.calls[0].body).toEqual({})
    expect(r.job.type).toBe("ai.models")
    const get = fakeClient(() => jsonResponse(200, { provider_id: "aip_1", items: ["a-model", "b-model"], discovered_at: "2026-01-01T00:00:00Z", stale: true }))
    const m = await getProviderModels("aip_1", {}, get.client)
    expect(get.calls[0].method).toBe("GET")
    expect(m).toEqual({ provider_id: "aip_1", items: ["a-model", "b-model"], discovered_at: "2026-01-01T00:00:00Z", stale: true })
  })

  test("stored models: never-discovered is valid, non-string items and a missing stale flag are rejected", () => {
    expect(parse(T.providerModels, { provider_id: "aip_1", items: [], discovered_at: null, stale: true }).items).toEqual([])
    expect(() => parse(T.providerModels, { items: [{ id: "x" }], discovered_at: null, stale: true })).toThrow()
    expect(() => parse(T.providerModels, { items: [], discovered_at: null })).toThrow()
  })
})
