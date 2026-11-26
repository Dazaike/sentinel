// Static rendering tests (react-dom/server, no DOM): untrusted values render as inert text, only provider
// source pages become links, nothing auto-fetches external resources, and the AI verdict carries no score.
import { describe, expect, test } from "bun:test"
import { renderToStaticMarkup } from "react-dom/server"
import { TooltipProvider } from "@/components/ui/tooltip"
import { analysisResult, type Verdict } from "@/lib/v1/types"
import { AnalysisMeta, ChatMessages, ModelReasoning, TransferPreviewView, VerdictView } from "./analysis/views"
import { EstimateView } from "./analysis/RunFlow"
import {
  fxAnalysis,
  fxChat,
  fxEstimateCloud,
  fxEstimateLocal,
  fxLegacyCompareAnalysis,
  fxReasoningIgnored,
  fxReasoningNotProvided,
  fxReasoningShown,
  fxVerdictWithProposal,
} from "./analysis/__fixtures__/analysis"
import { EvidenceCard, EvidenceTab } from "./investigations/EvidenceTab"
import { RuleSeverityCard } from "./investigations/OverviewTab"
import { fxEvidence, fxIntelEvidence, fxInvestigation, fxSnapshot, HOSTILE_TITLE } from "./investigations/__fixtures__/investigation"
import { IntelPreviewView } from "./research/ResearchTab"
import { fxIntelApprovalNeeded } from "./research/__fixtures__/research"
import { ProgressBar, Unavailable } from "./shared/kit"
import { StaticOverview } from "./static/StaticTab"
import { fxStatic, fxStaticUnsupported } from "./static/__fixtures__/static"

const html = (node: React.ReactNode) => renderToStaticMarkup(<TooltipProvider>{node}</TooltipProvider>)

const verdictOf = (): Verdict => {
  const r = analysisResult(fxAnalysis)
  if (r.kind !== "verdict") throw new Error("captured analysis has no verdict")
  return r.value
}

/** No element that loads or runs anything external. */
function assertInert(markup: string) {
  expect(markup).not.toMatch(/<script/i)
  expect(markup).not.toMatch(/<img/i)
  expect(markup).not.toMatch(/<iframe/i)
  expect(markup).not.toMatch(/<link/i)
  expect(markup).not.toMatch(/<[a-z][^>]*\son[a-z]+=/i)
  expect(markup).not.toMatch(/<[a-z][^>]*\ssrc=/i)
  expect(markup).not.toMatch(/href="(?!https:)/i)
}

const hrefs = (markup: string) => [...markup.matchAll(/<a [^>]*href="([^"]*)"[^>]*>/g)].map((m) => ({ href: m[1], tag: m[0] }))

describe("evidence rendering", () => {
  test("sample-controlled markup and URLs are escaped text, never links", () => {
    const m = html(<EvidenceCard e={fxSnapshot} />)
    assertInert(m)
    expect(m).toContain("&lt;script&gt;")
    expect(m).toContain("http://malicious.example/payload")
    expect(hrefs(m)).toEqual([])
    expect(m).toContain("Machine observation")
    expect(m).toContain("Not available at collection time: collected_at")
    expect(m).toContain("Command line, window title and path are controlled by the process")
  })

  test("only the https provider page is a link, with noreferrer noopener", () => {
    const m = html(<EvidenceCard e={fxIntelEvidence} />)
    assertInert(m)
    const links = hrefs(m)
    expect(links).toHaveLength(1)
    expect(links[0].href).toMatch(/^https:\/\/www\.virustotal\.com\//)
    expect(links[0].tag).toContain('rel="noreferrer noopener"')
    expect(m).toContain("javascript:alert(1)")
    expect(m).toContain("External claim")
  })

  test("intel evidence shows per-provider results, assessment and cache freshness", () => {
    const m = html(<EvidenceCard e={fxIntelEvidence} />)
    expect(m).toContain("malwarebazaar")
    expect(m).toContain("flagged")
    expect(m).toContain("no_scan")
    expect(m).toContain("fresh")
  })

  test("model interpretation evidence shows verdict and model, and stays text", () => {
    const m = html(<EvidenceCard e={fxEvidence[2]} />)
    assertInert(m)
    expect(m).toContain("aip_0190a0b0c0d0e0f00112233445566 / fixture-model-7b")
    expect(m).toContain("Model interpretation")
    expect(m).toContain("Suspicious")
    expect(m).toContain("Show the full analysis")
    expect(m).toContain(HOSTILE_TITLE.replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;"))
  })

  test("tab lists contradictions and unknowns", () => {
    const m = html(<EvidenceTab evidence={fxEvidence} total={3} latestVerdict={verdictOf()} focus={null} onEvidence={() => {}} />)
    assertInert(m)
    expect(m).toContain("Contradictory evidence")
    expect(m).toContain(verdictOf().contrary_evidence[0].text)
    expect(m).toContain("flagged by malwarebazaar; not flagged by virustotal")
    expect(m).toContain("Unknowns")
    expect(m).toContain("collected_at was not available")
  })
})

describe("chat, reasoning and intel preview", () => {
  test("chat transcript shows answer text, evidence refs and unknowns as plain text", () => {
    const m = html(<ChatMessages messages={fxChat} onEvidence={() => {}} />)
    assertInert(m)
    expect(m).toContain("Is it signed?")
    expect(m).toContain("It is not signed.")
    expect(m).toContain("Unknown: file hash")
    expect(m).toMatch(/ev_[0-9a-f]+/)
  })

  test("an assistant answer that fails validation is not shown", () => {
    const bad = { ...fxChat[1], answer: { answer: "<b>x</b>", evidence_refs: "not-a-list" } }
    const m = html(<ChatMessages messages={[bad]} />)
    expect(m).toContain("did not pass validation")
    expect(m).not.toContain("&lt;b&gt;x")
  })

  test("legacy compare analyses stay loadable but are not interpreted", () => {
    expect(fxLegacyCompareAnalysis.kind).toBe("ai.compare")
    expect(analysisResult(fxLegacyCompareAnalysis).kind).toBe("none")
    expect(fxLegacyCompareAnalysis.reasoning.requested).toBe("off")
  })

  test("model reasoning is collapsible, labelled untrusted and escaped", () => {
    const m = html(<ModelReasoning r={fxReasoningShown} />)
    assertInert(m)
    expect(m).toContain("<details")
    expect(m).toContain("Model reasoning")
    expect(m).toContain("Untrusted model output")
    expect(m).toContain("&lt;b&gt;check&lt;/b&gt;")
    expect(m).not.toContain("<b>check")
    expect(m).toContain("321 reasoning tokens")
  })

  test("reasoning states: not provided by this model, ignored by this provider, off", () => {
    expect(html(<ModelReasoning r={fxReasoningNotProvided} />)).toContain("Not provided by this model")
    expect(html(<ModelReasoning r={fxReasoningIgnored} />)).toContain("Ignored by this provider")
    expect(html(<ModelReasoning r={fxAnalysis.reasoning} />)).toContain("Reasoning was off")
  })

  test("analysis metadata and chat answers show the reasoning level used", () => {
    expect(html(<AnalysisMeta a={{ ...fxAnalysis, reasoning: fxReasoningShown }} />)).toMatch(/Reasoning.*High/)
    const m = html(<ChatMessages messages={[fxChat[0], { ...fxChat[1], reasoning: fxReasoningShown }]} />)
    expect(m).toContain("reasoning High")
    expect(m).toContain("Model reasoning")
  })

  test("intel preview shows the exact requests as text, not links", () => {
    const m = html(<IntelPreviewView need={fxIntelApprovalNeeded} />)
    assertInert(m)
    expect(m).toContain("https://www.virustotal.com/api/v3/files/")
    expect(hrefs(m)).toEqual([])
    expect(m).toContain("not shown")
  })
})

describe("verdict and severity", () => {
  test("verdict is qualitative: label and confidence words, no percentages or scores", () => {
    const m = html(<VerdictView v={fxVerdictWithProposal} />)
    expect(m).toContain("Suspicious")
    expect(m).toContain("medium confidence")
    expect(m).not.toMatch(/\d+\s*%/)
    expect(m).not.toMatch(/score/i)
    expect(m).toContain("Nothing changes unless you preview and accept it")
  })

  test("recommendations are buttons labelled by kind only when a handler is given", () => {
    const v = verdictOf()
    expect(v.recommendations.length).toBeGreaterThan(0)
    const plain = html(<VerdictView v={v} />)
    expect(plain).not.toContain("<button")
    expect(plain).not.toContain("Dig deeper")
    const live = html(<VerdictView v={{ ...v, recommendations: [{ text: "Check the origin.", kind: "investigate" }, { text: "Gather more.", kind: "collect_more" }] }} onRecommendation={() => {}} />)
    expect(live).toContain("Dig deeper")
    expect(live).toContain("Collect more evidence")
    expect(live).toContain("Check the origin.")
    expect(live).toContain("Sentinel never acts on recommendations by itself")
    expect((live.match(/<button/g) ?? []).length).toBe(2)
  })

  test("a verdict citing unknown evidence is flagged", () => {
    const m = html(<VerdictView v={verdictOf()} knownEvidence={new Set(["ev_other"])} />)
    expect(m).toContain("Cites evidence that is not part of this investigation")
  })

  test("rule severity card shows the deterministic source separately", () => {
    const m = html(<RuleSeverityCard inv={fxInvestigation} />)
    expect(m).toContain("Rule severity")
    expect(m).toContain("legacy deterministic rules")
    expect(m).toContain("Unsigned binary")
    expect(m).not.toContain("Suspicious")
  })
})

describe("transfer preview and estimates", () => {
  test("shows the exact redacted text (escaped placeholders marked), digest and field lists", () => {
    const p = fxEstimateCloud.transfer_preview!
    const m = html(<TransferPreviewView preview={p} />)
    assertInert(m)
    expect(m).toContain(p.payload_digest)
    expect(m).toContain(p.fields_redacted[0])
    expect(m).toContain("<mark")
    expect(m).toContain("\\u003cuser\\u003e")
  })

  test("cost, time and locality are explicit; unknown stays unknown", () => {
    const cloud = html(<EstimateView e={fxEstimateCloud} />)
    expect(cloud).toContain("Cloud provider (data leaves this PC)")
    expect(cloud).toContain("$")
    expect(cloud).toContain("unknown (no timing history")
    expect(cloud).toContain("required (ai.cloud_transfer)")
    const local = html(<EstimateView e={fxEstimateLocal} />)
    expect(local).toContain("Local model (stays on this PC)")
    expect(local).toContain("unknown (no price configured for this model)")
    expect(local).toContain("not required")
  })

  test("the estimate shows the reasoning level and its token allowance", () => {
    expect(html(<EstimateView e={fxEstimateLocal} />)).toContain("Reasoning")
    const high = html(<EstimateView e={{ ...fxEstimateLocal, reasoning: { level: "high", effort: "high", allowance_tokens: 8192 } }} />)
    expect(high).toContain("High · adds up to 8,192 output tokens")
  })
})

describe("static analysis rendering", () => {
  test("indicators are plain text; signature, packing and install time show their limitations next to the value", () => {
    const m = html(<StaticOverview r={fxStatic} />)
    assertInert(m)
    expect(hrefs(m)).toEqual([])
    expect(m).toContain("http://malware.example.invalid/payload.exe")
    expect(m).toContain("unsigned")
    expect(m).toContain("it is not evidence that the file is safe")
    expect(m).toContain("Packing is not a malicious verdict")
    expect(m).toContain("Install time")
    expect(m).toContain("not when the program first ran")
    expect(m).toContain("not a build or install date")
  })
  test("unsupported files say so and show the parse error", () => {
    const m = html(<StaticOverview r={fxStaticUnsupported} />)
    expect(m).toContain("unsupported")
    expect(m).toContain("Not a PE32/PE32+ image")
    expect(m).toContain("unsupported_format")
  })
})

describe("progress and unavailable states", () => {
  test("null progress is not drawn as a fake percentage", () => {
    const m = html(<ProgressBar value={null} label="x" />)
    expect(m).toContain("not measurable")
    expect(m).not.toContain("aria-valuenow")
    expect(html(<ProgressBar value={0.25} label="x" />)).toContain('aria-valuenow="25"')
  })

  test("unavailable capabilities explain why", () => {
    const m = html(<Unavailable title="Behavior is not available yet" reason="Available after advanced analysis integration." />)
    expect(m).toContain("Available after advanced analysis integration.")
  })
})
