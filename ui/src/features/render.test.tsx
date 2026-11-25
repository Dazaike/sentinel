// Static rendering tests (react-dom/server, no DOM): untrusted values render as inert text, only provider
// source pages become links, nothing auto-fetches external resources, and the AI verdict carries no score.
import { describe, expect, test } from "bun:test"
import { renderToStaticMarkup } from "react-dom/server"
import { TooltipProvider } from "@/components/ui/tooltip"
import { TransferPreviewView, VerdictView } from "./analysis/views"
import { EstimateView } from "./analysis/ExplainPanel"
import { fxAnalysis, fxEstimateCloud, fxEstimateLocal } from "./analysis/__fixtures__/analysis"
import { EvidenceCard, EvidenceTab } from "./investigations/EvidenceTab"
import { RuleSeverityCard } from "./investigations/OverviewTab"
import { fxEvidence, fxIntelEvidence, fxInvestigation, fxSnapshot, HOSTILE_TITLE } from "./investigations/__fixtures__/investigation"
import { ProgressBar, Unavailable } from "./shared/kit"

const html = (node: React.ReactNode) => renderToStaticMarkup(<TooltipProvider>{node}</TooltipProvider>)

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
    expect(m).toContain("fresh")
  })

  test("model output shows model/version and stays text", () => {
    const m = html(<EvidenceCard e={fxEvidence[2]} />)
    assertInert(m)
    expect(m).toContain("prov_local / fixture-model-7b")
    expect(m).toContain("Model interpretation")
    expect(m).toContain(HOSTILE_TITLE.replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;"))
  })

  test("tab lists contradictions and unknowns", () => {
    const m = html(<EvidenceTab evidence={fxEvidence} total={3} latestVerdict={fxAnalysis.result} focus={null} onEvidence={() => {}} />)
    assertInert(m)
    expect(m).toContain("Contradictory evidence")
    expect(m).toContain("A reputation provider reports no detections.")
    expect(m).toContain("Provider A reports clean, provider B reports 3 detections.")
    expect(m).toContain("Unknowns")
    expect(m).toContain("collected_at was not available")
  })
})

describe("verdict and severity", () => {
  test("verdict is qualitative: label and confidence words, no percentages or scores", () => {
    const m = html(<VerdictView v={fxAnalysis.result!} />)
    expect(m).toContain("Suspicious")
    expect(m).toContain("medium confidence")
    expect(m).not.toMatch(/\d+\s*%/)
    expect(m).not.toMatch(/score/i)
    expect(m).toContain("Nothing changes unless you preview and accept it")
  })

  test("a verdict citing unknown evidence is flagged", () => {
    const m = html(<VerdictView v={fxAnalysis.result!} knownEvidence={new Set(["ev_other"])} />)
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
  test("shows the exact redacted text, digest and field lists", () => {
    const p = fxEstimateCloud.transfer_preview!
    const m = html(<TransferPreviewView preview={p} />)
    assertInert(m)
    expect(m).toContain(p.payload_digest)
    expect(m).toContain("process.cmd, host")
    expect(m).toContain("<mark")
    expect(m).toContain("&lt;user&gt;")
  })

  test("unknown cost and time are labelled unknown; locality is explicit", () => {
    const cloud = html(<EstimateView e={fxEstimateCloud} />)
    expect(cloud).toContain("Cloud provider (data leaves this PC)")
    expect(cloud).toContain("unknown (no price configured for this model)")
    expect(cloud).toContain("required (ai.cloud_transfer)")
    const local = html(<EstimateView e={fxEstimateLocal} />)
    expect(local).toContain("Local model (stays on this PC)")
    expect(local).toContain("not required")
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
