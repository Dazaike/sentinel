// SYNTHETIC TEST FIXTURE — not real data. Used only by tests and the opt-in dev fixture mode.
// Sample-controlled fields deliberately contain markup and URLs to prove they render as inert text.
import type { Evidence, Investigation } from "@/lib/v1/types"

export const FX_INV_ID = "inv_0190a0b0c0d0e0f00112233445566"
export const FX_EV_SNAPSHOT = "ev_0190a0b0c0d0e0f0aabbccddeeff00"
export const FX_EV_INTEL = "ev_0190a0b0c0d0e0f0aabbccddeeff01"
export const FX_EV_AI = "ev_0190a0b0c0d0e0f0aabbccddeeff02"
export const FX_SHA = "a".repeat(64)

export const HOSTILE_TITLE = '<img src=x onerror="alert(1)">evil'
export const HOSTILE_URL = "http://malicious.example/payload?x=<script>alert(1)</script>"

export const fxSnapshot: Evidence = {
  id: FX_EV_SNAPSHOT,
  investigation_id: FX_INV_ID,
  kind: "observation.process",
  source: "sentinel.live",
  trust_class: "machine_observation",
  observed_at: "2026-01-01T00:00:00.000Z",
  data: {
    target: { type: "process", id: "proc:4242:2026-01-01T00:00:00", request: { type: "process", pid: 4242 } },
    record: {
      pid: 4242,
      ppid: 1,
      name: "fixture-sample.exe",
      path: "C:\\Fixtures\\fixture-sample.exe",
      cmd: `fixture-sample.exe --open ${HOSTILE_URL}`,
      start: "2026-01-01T00:00:00",
      sig: { status: "NotSigned", signer: "" },
      title: HOSTILE_TITLE,
      sha256: FX_SHA,
    },
    rule: { level: 1, severity: "low", flags: [["low", "Unsigned binary"]], excluded: null, excluded_flags: [] },
    collected_at: "2026-01-01T00:00:00.000Z",
    missing_fields: ["collected_at"],
  },
  limitations: ["Command line, window title and path are controlled by the process and are untrusted data."],
  provenance: { source: "sentinel.live", tool: "sentinel.legacy", tool_version: "1", collected_at: "2026-01-01T00:00:00.000Z" },
  digest: "1".repeat(64),
  supersedes: null,
  superseded_by: null,
  created_at: "2026-01-01T00:00:00.000Z",
}

export const fxIntelEvidence: Evidence = {
  id: FX_EV_INTEL,
  investigation_id: FX_INV_ID,
  kind: "intel.reputation",
  source: "sentinel.intel",
  trust_class: "external_claim",
  observed_at: "2026-01-01T00:05:00.000Z",
  // Real `intel.reputation` data shape (docs/api/intel.md §4) with hostile source URLs added.
  data: {
    research_id: "rsr_0190a0b0c0d0e0f00112233445566",
    indicator: { type: "sha256", value: FX_SHA },
    results: [
      { provider: "virustotal", status: "ok", cached_status: null, assessment: "not_flagged", fetched_at: "2026-01-01T00:05:00.000Z", expires_at: "2099-01-02T00:05:00.000Z", stale: false, summary: { malicious: 0 }, source_ids: ["src_a"], error: null, retry_after_s: null },
      { provider: "malwarebazaar", status: "ok", cached_status: null, assessment: "flagged", fetched_at: "2026-01-01T00:05:00.000Z", expires_at: "2099-01-02T00:05:00.000Z", stale: false, summary: { listed: true }, source_ids: ["src_b"], error: null, retry_after_s: null },
      { provider: "autoruns_vt", status: "unconfigured", cached_status: null, assessment: "unknown", fetched_at: null, expires_at: null, stale: false, summary: {}, source_ids: [], error: { code: "no_scan", message: "no completed autoruns scan is available" }, retry_after_s: null },
    ],
    contradictions: [
      {
        indicator: { type: "sha256", value: FX_SHA },
        kind: "provider_disagreement",
        flagged_by: [{ provider: "malwarebazaar", source_ids: ["src_b"], fetched_at: "2026-01-01T00:05:00.000Z", stale: false }],
        not_flagged_by: [{ provider: "virustotal", source_ids: ["src_a"], fetched_at: "2026-01-01T00:05:00.000Z", stale: false }],
        note: "Providers disagree. Both claims are preserved; neither is verified.",
      },
    ],
    sources: [
      { id: "src_a", url: "https://www.virustotal.com/gui/file/" + FX_SHA, title: "Fixture provider page", provider: "virustotal", retrieved_at: "2026-01-01T00:05:00.000Z" },
      { id: "src_x", url: HOSTILE_URL, title: "Extracted URL (must not be a link)", provider: "fixture" },
      { id: "src_y", url: "javascript:alert(1)", title: "Script URL (must not be a link)", provider: "fixture" },
    ],
  },
  limitations: ["External claim; not verified locally."],
  provenance: { source: "fixture-intel", tool: "sentinel.intel", tool_version: "1", collected_at: "2026-01-01T00:05:00.000Z" },
  digest: "2".repeat(64),
  supersedes: null,
  superseded_by: null,
  created_at: "2026-01-01T00:05:00.000Z",
}

export const fxAiEvidence: Evidence = {
  id: FX_EV_AI,
  investigation_id: FX_INV_ID,
  kind: "ai.interpretation",
  source: "sentinel.ai",
  trust_class: "model_interpretation",
  observed_at: "2026-01-01T00:10:00.000Z",
  // Real `ai.interpretation` data shape (docs/api/ai.md "Analysis"); the full verdict lives in GET /analysis/:id.
  data: {
    analysis_id: "an_0190a0b0c0d0e0f00112233445566",
    status: "completed",
    verdict: "suspicious",
    confidence: "medium",
    summary: `Unsigned binary launched with a URL argument. ${HOSTILE_TITLE}`,
    provider_id: "aip_0190a0b0c0d0e0f00112233445566",
    model: "fixture-model-7b",
    locality: "local",
    evidence_digest: "e".repeat(64),
    evidence_refs: [FX_EV_SNAPSHOT, FX_EV_INTEL],
  },
  limitations: ["Model output; a second opinion, not proof."],
  provenance: { source: "sentinel.ai", tool: "fixture-model-7b", tool_version: "prompt-v1", collected_at: "2026-01-01T00:10:00.000Z" },
  digest: "3".repeat(64),
  supersedes: null,
  superseded_by: null,
  created_at: "2026-01-01T00:10:00.000Z",
}

export const fxEvidence: Evidence[] = [fxSnapshot, fxIntelEvidence, fxAiEvidence]

export const fxInvestigation: Investigation = {
  id: FX_INV_ID,
  target: { type: "process", id: "proc:4242:2026-01-01T00:00:00", label: "fixture-sample.exe (PID 4242)" },
  status: "open",
  notes: "",
  revision: 1,
  snapshot_evidence_id: FX_EV_SNAPSHOT,
  rule_severity: { level: 1, severity: "low", flags: [["low", "Unsigned binary"]], excluded: null, excluded_flags: [], source: "legacy deterministic rules" },
  created_at: "2026-01-01T00:00:00.000Z",
  updated_at: "2026-01-01T00:00:00.000Z",
  limitations: ["rule_severity comes only from deterministic rules; AI verdicts are separate analyses."],
  evidence_refs: [FX_EV_SNAPSHOT],
  snapshot: fxSnapshot,
}
