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
  source: "fixture-intel",
  trust_class: "external_claim",
  observed_at: "2026-01-01T00:05:00.000Z",
  data: {
    indicator: { type: "sha256", value: FX_SHA },
    status: "ok",
    fetched_at: "2026-01-01T00:05:00.000Z",
    expires_at: "2099-01-02T00:05:00.000Z",
    stale: false,
    contradictions: ["Provider A reports clean, provider B reports 3 detections."],
    sources: [
      { url: "https://www.virustotal.com/gui/file/" + FX_SHA, title: "Fixture provider page", provider: "fixture-intel", retrieved_at: "2026-01-01T00:05:00.000Z" },
      { url: HOSTILE_URL, title: "Extracted URL (must not be a link)" },
      { url: "javascript:alert(1)", title: "Script URL (must not be a link)" },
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
  data: {
    provider_id: "prov_local",
    model: "fixture-model-7b",
    result: {
      verdict: "suspicious",
      confidence: "medium",
      summary: `Unsigned binary launched with a URL argument. ${HOSTILE_TITLE}`,
      claims: [
        { text: "The binary is unsigned.", stance: "supports", evidence_refs: [FX_EV_SNAPSHOT] },
        { text: "One provider reports it clean.", stance: "contradicts", evidence_refs: [FX_EV_INTEL] },
      ],
      contrary_evidence: [{ text: "No network connections were observed.", evidence_refs: [FX_EV_SNAPSHOT] }],
      unknowns: ["Whether the file was downloaded by the user."],
      recommendations: [{ text: "Run static analysis.", kind: "collect_more" }],
      proposal: null,
    },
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
