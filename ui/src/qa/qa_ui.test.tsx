// Agent 10 (independent QA), phase 2 UI audit. Static rendering (react-dom/server) and source guards only: no browser.
// `test_ok_*` checks secure behaviour that was verified and must keep passing. `test_finding_*` asserts the secure
// behaviour of an open finding (SENTINEL_QA_SECURITY_REPORT.md), so it fails while the finding is open.
import { describe, expect, test } from "bun:test"
import { renderToStaticMarkup } from "react-dom/server"
import { TooltipProvider } from "@/components/ui/tooltip"
import { contract2 } from "@/features/__fixtures__/captured/contract2"
import { fxChat, fxEstimateCloud, fxVerdictWithProposal } from "@/features/analysis/__fixtures__/analysis"
import { ChatMessages, TransferPreviewView, VerdictView } from "@/features/analysis/views"
import { FunctionPseudocode } from "@/features/deep/DeepPanel"
import { ComparisonView } from "@/features/deep/References"
import { BaselineComparisonView } from "@/features/history/BaselinesView"
import { downloadExport, type DownloadEnv } from "@/features/history/download"
import { GraphView } from "@/features/history/GraphTab"
import { StoragePanel } from "@/features/history/HealthView"
import { FpReviewList, HistoryView } from "@/features/history/HistoryTab"
import { ExportResultView, ReplayView } from "@/features/history/replay"
import { TimelineView } from "@/features/history/TimelineTab"
import { EvidenceCard } from "@/features/investigations/EvidenceTab"
import { fxEvidence } from "@/features/investigations/__fixtures__/investigation"
import { IntelPreviewView } from "@/features/research/ResearchTab"
import { fxIntelApprovalNeeded } from "@/features/research/__fixtures__/research"
import { sandboxStartGate } from "@/features/sandbox/gate"
import { BackendCard, StatusPanel } from "@/features/sandbox/SandboxView"
import { ReportView } from "@/features/sandbox/session"
import { CopyValue, JsonText, UntrustedText } from "@/features/shared/kit"
import { StaticOverview, StaticTab } from "@/features/static/StaticTab"
import { fxStatic } from "@/features/static/__fixtures__/static"
import { discoverModels, getProviderModels } from "@/lib/v1/api"
import { followJob } from "@/lib/v1/jobs"
import { providerSourceHref } from "@/lib/v1/present"
import { fakeClient, jobJson, jsonResponse, sseResponse, TEST_TOKEN } from "@/lib/v1/testkit"
import * as T from "@/lib/v1/types"
import { parse, type Check } from "@/lib/v1/validate"

// ---------------------------------------------------------------- helpers

/** Markup, markdown links/images, an inline handler, a raw anchor and a bare external URL in one value. */
const HOSTILE =
  '<script>alert(1)</script><img src=x onerror=alert(2)> [click](javascript:alert(3)) ![i](https://evil.example/i.png) <a href="https://evil.example/">a</a> https://evil.example/p'
const URL_KEYS = new Set(["url", "href", "link", "source_url", "uri"])
const TEXT_KEYS = new Set([
  "name", "label", "display_name", "filename", "path", "title", "summary", "detail", "excerpt", "message", "note", "notes", "description",
  "cmd", "command_line", "pseudocode", "content", "text", "rationale", "recommendation", "signer", "product", "vendor", "version",
])

/**
 * Every free-text string (named text keys, or any value containing whitespace) gets the hostile payload; URL fields
 * become `javascript:` URLs. Identifiers and enum values stay as captured, so the result still passes the validators.
 */
function hostile(v: unknown, key = "", payload = HOSTILE): unknown {
  if (typeof v === "string") return URL_KEYS.has(key) ? "javascript:alert(1)" : TEXT_KEYS.has(key) || /\s/.test(v) ? `${payload} ${v}` : v
  if (Array.isArray(v)) return v.map((x) => hostile(x, key, payload))
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, hostile(x, k, payload)]))
  return v
}

const captured = <C,>(name: string, check: Check<C>, payload = HOSTILE): C => {
  const r = contract2[name]
  if (!r) throw new Error(`missing capture ${name}`)
  return parse(check, hostile(r.body, "", payload))
}

const html = (node: React.ReactNode) => renderToStaticMarkup(<TooltipProvider>{node}</TooltipProvider>)

const anchors = (m: string) => [...m.matchAll(/<a\s[^>]*>/gi)].map((x) => x[0])
const attr = (tag: string, name: string) => new RegExp(`\\s${name}="([^"]*)"`, "i").exec(tag)?.[1] ?? null

/** Inert: nothing that loads or runs, and the only anchors are approved provider pages opened without opener/referrer. */
function assertInertWithProviderLinksOnly(m: string) {
  expect(m).not.toMatch(/<script/i)
  expect(m).not.toMatch(/<img/i)
  expect(m).not.toMatch(/<iframe|<object|<embed|<frame/i)
  expect(m).not.toMatch(/<link|<meta|<base/i)
  // Attribute names only (quoted values removed), so escaped payload text inside a title="…" is not mistaken for one.
  const tags = [...m.matchAll(/<[a-z][^>]*>/gi)].map((x) => x[0].replace(/"[^"]*"/g, '""'))
  for (const t of tags) {
    expect(t).not.toMatch(/\son[a-z]+=/i)
    expect(t).not.toMatch(/\s(src|srcdoc|formaction|action|xlink:href)=/i)
  }
  for (const a of anchors(m)) {
    const href = attr(a, "href")
    expect(href !== null && providerSourceHref(href.replace(/&amp;/g, "&")) !== null).toBe(true)
    const rel = (attr(a, "rel") ?? "").split(/\s+/)
    expect(rel).toContain("noopener")
    expect(rel).toContain("noreferrer")
  }
}

/** The payload reached the rendering, as escaped text. */
const escaped = (m: string) => expect(m).toContain("&lt;script&gt;alert(1)&lt;/script&gt;")

// Product source files (no tests, fixtures or test helpers), read through a non-literal specifier so `tsc -b` with
// `types: ["vite/client"]` does not need @types/node.
type Fs = {
  readdirSync(p: URL, o: { recursive: true }): string[]
  readFileSync(p: URL, e: "utf8"): string
  statSync(p: URL): { isFile(): boolean }
}
const fsName = "node:fs"
const fs = (await import(/* @vite-ignore */ fsName)) as Fs
const SRC = new URL("../", import.meta.url)
const sources: { rel: string; text: string }[] = fs
  .readdirSync(SRC, { recursive: true })
  .map((p) => p.replace(/\\/g, "/"))
  .filter((p) => /\.(ts|tsx)$/.test(p) && !/\.test\.tsx?$/.test(p) && !p.includes("__fixtures__/") && !p.startsWith("qa/"))
  .filter((p) => !["lib/v1/testkit.ts", "lib/v1/bun-test.d.ts"].includes(p))
  .map((rel) => ({ rel, text: fs.readFileSync(new URL(rel, SRC), "utf8") }))
const lines = (filter: (rel: string) => boolean = () => true) =>
  sources.filter((s) => filter(s.rel)).flatMap((s) => s.text.split("\n").map((line, i) => ({ at: `${s.rel}:${i + 1}`, line })))
const hits = (re: RegExp, filter?: (rel: string) => boolean) => lines(filter).filter((l) => re.test(l.line)).map((l) => `${l.at}: ${l.line.trim()}`)

// ---------------------------------------------------------------- adversarial rendering (QA-05 / QA-27 sinks and pass 2)

describe("QA phase 2: adversarial data renders as inert text", () => {
  test("test_ok_no_active_non_provider_links_in_rendered_evidence_with_adversarial_data", () => {
    const ev = [
      ...fxEvidence.map((e) => parse(T.evidence, hostile(e))),
      ...captured("inv_proc_evidence", T.paged(T.evidence)).items,
      ...captured("inv_art_evidence", T.paged(T.evidence)).items,
    ]
    // Sources that look like provider pages but are not: every one must stay text.
    const lookalikes = [
      "http://www.virustotal.com/gui/file/x", "https://user:pw@www.virustotal.com/gui/file/x", "https://www.virustotal.com:8443/gui/file/x",
      "https://www.virustotal.com.evil.example/gui/file/x", "https://evil.example/www.virustotal.com", "javascript:alert(1)//https://www.virustotal.com",
      "data:text/html,<script>alert(1)</script>", "//www.virustotal.com/gui/file/x", "https://xn--virustotl-63a.com/gui/file/x",
    ]
    const intel = ev.find((e) => e.kind === "intel.reputation")!
    const withLookalikes = { ...intel, data: { ...(intel.data as Record<string, unknown>), sources: lookalikes.map((url) => ({ url, title: HOSTILE, provider: "virustotal" })) } }
    for (const e of [...ev, withLookalikes]) {
      const m = html(<EvidenceCard e={e} />)
      assertInertWithProviderLinksOnly(m)
    }
    expect(anchors(html(<EvidenceCard e={withLookalikes} />))).toHaveLength(0)
    escaped(html(<EvidenceCard e={ev[0]} />))
    // Positive control: the real provider page of the captured intel evidence is still a link.
    expect(anchors(html(<EvidenceCard e={fxEvidence[1]} />)).length).toBeGreaterThan(0)
  })

  test("test_ok_hostile_markup_is_inert_text_in_every_pass2_view", () => {
    const report = captured("sbxmock_report", T.sandboxReportEnvelope).report
    const views: Record<string, React.ReactNode> = {
      "sandbox report": <ReportView report={report} />,
      "sandbox status": <StatusPanel s={captured("sbx_status", T.sandboxStatus)} />,
      "sandbox backends": captured("sbx_backends", T.items(T.sandboxBackend)).items.map((b) => <BackendCard key={b.id} b={b} />),
      "export preview": <ExportResultView exp={captured("hist_export_html", T.exportResult)} format="html" onDownload={() => {}} />,
      pseudocode: <FunctionPseudocode f={captured("deep_function", T.functionDetail)} />,
      comparison: <ComparisonView c={captured("deep_comparison", T.comparison)} referenceName={HOSTILE} />,
      timeline: <TimelineView t={captured("hist_timeline", T.timeline)} />,
      history: <HistoryView h={captured("hist_history_after", T.history)} />,
      graph: <GraphView g={captured("hist_graph", T.graph)} />,
      replay: <ReplayView r={captured("hist_replay_rules", T.replay)} />,
      "baseline comparison": <BaselineComparisonView c={captured("hist_baseline_compare", T.baselineComparison)} />,
      storage: <StoragePanel s={captured("hist_storage", T.storage)} onCleaned={() => {}} />,
      "fp reviews": <FpReviewList reviews={captured("hist_fp_list", T.paged(T.fpReview)).items} />,
      "static overview": <StaticOverview r={parse(T.staticResult, hostile(fxStatic))} />,
      verdict: <VerdictView v={hostile(fxVerdictWithProposal) as T.Verdict} />,
      chat: <ChatMessages messages={fxChat.map((c) => parse(T.chatMessage, hostile(c)))} />,
      "intel preview": <IntelPreviewView need={parse(T.intelApprovalNeeded, hostile(fxIntelApprovalNeeded))} />,
      "transfer preview": <TransferPreviewView preview={parse(T.transferPreview, hostile(fxEstimateCloud.transfer_preview))} />,
    }
    for (const node of Object.values(views)) {
      const m = html(node)
      assertInertWithProviderLinksOnly(m)
      expect(anchors(m)).toHaveLength(0)
    }
    // The payload reached the views that carry free text.
    for (const name of ["sandbox report", "pseudocode", "timeline", "verdict", "chat", "intel preview"]) escaped(html(views[name]))
  })

  test("test_ok_provider_link_policy_accepts_only_exact_https_provider_hosts", () => {
    for (const bad of [
      "javascript:alert(1)", "data:text/html,x", "http://www.virustotal.com/x", "https://a:b@www.virustotal.com/x", "https://www.virustotal.com:444/x",
      "https://www.virustotal.com.evil.example/x", "https://evilvirustotal.com/x", "https://sub.bazaar.abuse.ch/x", "https://www.virustotal.com./x",
      "//www.virustotal.com/x", "https://203.0.113.5/x", "https://[2001:db8::1]/x", "", "not a url",
    ])
      expect(providerSourceHref(bad)).toBeNull()
    expect(providerSourceHref("https://www.virustotal.com/gui/file/" + "a".repeat(64))).toBe("https://www.virustotal.com/gui/file/" + "a".repeat(64))
    expect(providerSourceHref("https://urlhaus.abuse.ch/host/example.com/")).toBe("https://urlhaus.abuse.ch/host/example.com/")
  })
})

// ---------------------------------------------------------------- QA-37 (finding)

const BIDI = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/

describe("QA-37: bidi control characters in untrusted text", () => {
  test("test_finding_bidi_controls_rendered_raw_in_untrusted_text", () => {
    // "invoice<RLO>fdp.exe" is displayed as "invoiceexe.pdf": a sample-controlled name spoofs its own extension.
    const spoof = "invoice\u202Efdp.exe"
    const ev = parse(T.evidence, hostile(fxEvidence[0], "", spoof))
    const rendered = [
      html(<CopyValue value={spoof} />),
      html(<UntrustedText label="Strings" text={`C:\\Users\\Public\\${spoof} \u2066x\u2069`} />),
      html(<JsonText value={{ name: spoof }} />),
      html(<EvidenceCard e={ev} />),
      html(<TimelineView t={captured("hist_timeline", T.timeline, spoof)} />),
    ]
    for (const m of rendered) expect(BIDI.test(m)).toBe(false)
  })

  test("test_ok_bidi_controls_visible_in_every_pass2_view_with_adversarial_data", () => {
    // Phase 3 guard for the QA-37 fix (JSX runtime wrapper, `ui/src/lib/jsx/`): the spoof string in every free-text
    // field of every pass 2 view, the static overview and the evidence cards is shown with visible ⟨U+…⟩ markers.
    const spoof = "invoice\u202Efdp.exe"
    const nodes: React.ReactNode[] = [
      <ReportView key="a" report={captured("sbxmock_report", T.sandboxReportEnvelope, spoof).report} />,
      <StatusPanel key="b" s={captured("sbx_status", T.sandboxStatus, spoof)} />,
      <ExportResultView key="c" exp={captured("hist_export_html", T.exportResult, spoof)} format="html" onDownload={() => {}} />,
      <FunctionPseudocode key="d" f={captured("deep_function", T.functionDetail, spoof)} />,
      <ComparisonView key="e" c={captured("deep_comparison", T.comparison, spoof)} referenceName={spoof} />,
      <HistoryView key="f" h={captured("hist_history_after", T.history, spoof)} />,
      <GraphView key="g" g={captured("hist_graph", T.graph, spoof)} />,
      <ReplayView key="h" r={captured("hist_replay_rules", T.replay, spoof)} />,
      <BaselineComparisonView key="i" c={captured("hist_baseline_compare", T.baselineComparison, spoof)} />,
      <StaticOverview key="j" r={parse(T.staticResult, hostile(fxStatic, "", spoof))} />,
      ...fxEvidence.map((e) => <EvidenceCard key={e.id} e={parse(T.evidence, hostile(e, "", spoof))} />),
    ]
    for (const n of nodes) {
      const m = html(n)
      expect(BIDI.test(m)).toBe(false)
    }
    expect(html(nodes[0])).toContain("⟨U+202E⟩")
  })

  test("test_finding_bidi_controls_raw_in_prefilled_input_values", () => {
    // QA-39: the QA-37 runtime wrapper deliberately skips `value`, so the Static tab's "File to analyze" field,
    // prefilled from the snapshot's sample-controlled path (StaticTab.tsx:517, :536), shows ".\invoiceexe.pdf" for
    // "invoice<RLO>fdp.exe" — the file the user is about to register.
    const snap = fxEvidence[0]
    const data = snap.data as Record<string, unknown>
    const record = { ...(data.record as Record<string, unknown>), path: "C:\\Users\\Public\\invoice\u202Efdp.exe" }
    const m = html(<StaticTab investigationId="inv_qa" evidence={[{ ...snap, data: { ...data, record } }]} onChanged={() => {}} />)
    const input = /<input[^>]*value="([^"]*)"/.exec(m)
    expect(input?.[1]).toContain("fdp.exe")
    expect(BIDI.test(input?.[1] ?? "")).toBe(false)
  })
})

// ---------------------------------------------------------------- source guards

describe("QA phase 2: source guards over ui/src (product code only)", () => {
  test("test_ok_source_scan_covers_the_product_tree", () => {
    expect(sources.length).toBeGreaterThan(60)
    expect(sources.some((s) => s.rel === "features/research/ResearchTab.tsx")).toBe(true)
  })

  test("test_ok_no_raw_html_sinks_in_product_code", () => {
    expect(
      hits(/dangerouslySetInnerHTML|\.(inner|outer)HTML\b|insertAdjacentHTML|srcdoc|srcDoc|<iframe|<object|<embed|document\.write|DOMParser|createContextualFragment|\beval\(|new Function\(/),
    ).toEqual([])
  })

  test("test_ok_no_markdown_or_html_renderer_dependency", () => {
    expect(hits(/from ["'](react-markdown|marked|markdown-it|remark|rehype|dompurify|html-react-parser)/)).toEqual([])
  })

  test("test_ok_every_investigation_link_goes_through_providerSourceHref_with_noopener_noreferrer", () => {
    const isNew = (rel: string) => rel.startsWith("features/") || rel.startsWith("lib/")
    const jsxHrefs = lines(isNew).filter((l) => /\shref=/.test(l.line))
    expect(jsxHrefs.length).toBeGreaterThan(0)
    for (const l of jsxHrefs) {
      expect(`${l.at}: ${l.line.trim()}`).toMatch(/href=\{href\} target="_blank" rel="noreferrer noopener"/)
      const file = sources.find((s) => l.at.startsWith(s.rel + ":"))!
      expect(file.text).toContain("const href = providerSourceHref(")
    }
    // No navigation or popup APIs anywhere in product code.
    expect(hits(/window\.open|location\.(href|assign|replace)\s*[=(]|location\s*=|\.navigate\(/)).toEqual([])
  })

  test("test_ok_legacy_external_links_only_reach_fixed_reputation_sites", () => {
    // Pre-existing Inspector links (not new in the upgrade): fixed hosts, values URL-encoded or a hash.
    const legacy = (rel: string) => rel.startsWith("components/") || rel.startsWith("views/")
    const urls = lines(legacy).flatMap((l) => [...l.line.matchAll(/https?:\/\/[^\s"'`$]+/g)].map((m) => `${l.at}: ${m[0]}`))
    for (const u of urls) expect(u).toMatch(/: https:\/\/www\.(virustotal|abuseipdb)\.com\//)
  })

  test("test_ok_token_never_stored_or_logged_in_the_browser", () => {
    // The token is read from the page's meta tag and sent only as the X-Token header: by the v1 client and by the
    // legacy dashboard client (`lib/api.ts`, unchanged by the upgrade).
    expect(hits(/["']X-Token["']/).map((h) => h.split(":")[0])).toEqual(["lib/api.ts", "lib/v1/client.ts"])
  })

  test("test_ok_user_confirmations_are_created_only_by_the_approval_dialog_confirm_handler", () => {
    const calls = hits(/userConfirmed\(\)/).filter((h) => !h.includes("export const userConfirmed") && !/^\S+: (\/\/|\/\*|\*)/.test(h))
    expect(calls).toHaveLength(1)
    expect(calls[0]).toMatch(/^features\/analysis\/ApprovalDialog\.tsx:\d+: await onConfirm\(userConfirmed\(\)\)$/)
    // Every approval issued by a screen passes the confirmation it received from that dialog.
    const issues = hits(/\bissueApproval\(/, (rel) => rel.startsWith("features/"))
    expect(issues.length).toBeGreaterThan(5)
    for (const i of issues) expect(i).toMatch(/issueApproval\(.+, c\)$/)
  })

  test("test_ok_model_discovery_is_a_click_only_post_and_the_stored_list_is_a_get", async () => {
    const { client, calls } = fakeClient((c) =>
      c.method === "GET" ? jsonResponse(200, { provider_id: "aip_x", items: ["m1"], discovered_at: null, stale: true }) : jsonResponse(202, { job: jobJson({ type: "ai.models" }) }),
    )
    await getProviderModels("aip_x", {}, client)
    await discoverModels("aip_x", client)
    expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual(["GET /api/v1/providers/aip_x/models", "POST /api/v1/providers/aip_x/models"])
    const callers = hits(/\bdiscoverModels\(/, (rel) => rel.startsWith("features/"))
    expect(callers).toHaveLength(1)
    expect(callers[0]).toMatch(/onClick=\{\(\) => startJob\(/)
  })

  test("test_ok_fixtures_only_reach_the_dev_build_behind_import_meta_env_DEV", () => {
    const imports = hits(/__fixtures__/)
    expect(imports).toHaveLength(1)
    expect(imports[0]).toMatch(/^App\.tsx:\d+: if \(FIXTURES\) \(await import\("@\/features\/dev\/__fixtures__\/transport"\)\)/)
    const app = sources.find((s) => s.rel === "App.tsx")!.text
    expect(app).toMatch(/const FIXTURES = import\.meta\.env\.DEV && /)
  })
})

// ---------------------------------------------------------------- runtime guards

describe("QA phase 2: runtime guards", () => {
  test("test_ok_job_stream_and_polling_send_the_token_only_as_a_header", async () => {
    let stream = 0
    const { client, calls } = fakeClient((c) => {
      if (c.url.includes("/events") && c.headers["accept"] === "text/event-stream") {
        stream++
        return stream === 1 ? sseResponse(["event: reconnect\ndata: {}\n\n"]) : jsonResponse(429, { error: { code: "rate_limited", message: "cap", request_id: "r" } })
      }
      if (c.url.includes("/events"))
        return jsonResponse(200, { items: [], after: 0, next_after: 0, terminal: true, job: { id: "job_test", state: "completed", stage: null, progress: null } })
      return jsonResponse(200, jobJson({ state: "completed", result: {} }))
    })
    await followJob(parse(T.job, jobJson()), { client, sleep: async () => {} })
    expect(calls.length).toBeGreaterThan(2)
    for (const c of calls) {
      expect(c.url).not.toContain(TEST_TOKEN)
      expect(c.url).not.toMatch(/[?&](token|access_token|x-token|authorization)=/i)
      expect(c.headers["x-token"]).toBe(TEST_TOKEN)
    }
  })

  test("test_ok_client_refuses_any_url_carrying_the_token", async () => {
    const { client, calls } = fakeClient(() => jsonResponse(200, {}))
    for (const [path, query] of [
      [`/jobs/${TEST_TOKEN}`, {}],
      ["/jobs", { q: TEST_TOKEN }],
      ["/jobs", { Access_Token: "x" }],
      ["/jobs", { AUTHORIZATION: "Bearer x" }],
    ] as [string, Record<string, string>][])
      await expect(client.get(path, T.job, { query })).rejects.toMatchObject({ code: "token_in_url_refused" })
    expect(calls).toHaveLength(0)
  })

  test("test_ok_sandbox_start_stays_disabled_with_the_server_reason_whatever_else_claims_readiness", () => {
    const status = parse(T.sandboxStatus, contract2.sbx_status.body)
    const claimsReady = { ...status, containment_verified: true, sessions: { ...status.sessions, unreconciled: [] } }
    const g = sandboxStartGate({ ...claimsReady, execution: { available: false, reason: "QA: execution disabled" } }, { state: "awaiting_approval", execution_enabled: true })
    expect(g).toEqual({ enabled: false, reason: "QA: execution disabled" })
    // An empty server reason still yields a visible reason.
    const g2 = sandboxStartGate({ ...claimsReady, execution: { available: false, reason: "" } }, { state: "awaiting_approval", execution_enabled: true })
    expect(g2.enabled).toBe(false)
    expect((g2.reason ?? "").length).toBeGreaterThan(10)
    // The status panel never turns a backend's claim into a containment guarantee (server-supplied text removed first).
    const shown = { ...status, execution: { available: false, reason: "QA: execution disabled" } }
    let m = html(<StatusPanel s={shown} />)
    expect(m).toContain("QA: execution disabled")
    const serverText: string[] = []
    JSON.stringify(shown, (_, v: unknown) => (typeof v === "string" && serverText.push(v), v))
    for (const s of serverText.sort((a, b) => b.length - a.length))
      m = m.split(s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#x27;")).join("")
    expect(m).not.toMatch(/\b(isolated|contained|safe to run|guaranteed)\b/i)
  })

  test("test_ok_hostile_export_is_saved_as_octet_stream_blob_with_a_plain_name", async () => {
    const blobs: Blob[] = []
    const made: { href: string; download: string; rel: string }[] = []
    const env: DownloadEnv = {
      createAnchor: () => {
        const a = { href: "", download: "", rel: "", click() {} }
        made.push(a)
        return a
      },
      createObjectURL: (b) => {
        blobs.push(b)
        return "blob:qa/1"
      },
      revokeObjectURL: () => {},
    }
    const content = `<!DOCTYPE html><script>alert(1)</script>${HOSTILE}`
    const name = downloadExport({ content, filename: "..\\..\\Start Menu\\Programs\\Startup\\evil\u202Efdp.hta" }, "html", env)
    expect(name).toMatch(/^[A-Za-z0-9._-]+\.html$/)
    expect(blobs[0].type).toBe("application/octet-stream")
    expect(await blobs[0].text()).toBe(content)
    expect(made[0].href).toBe("blob:qa/1")
  })
})
