// SYNTHETIC TEST FIXTURE — not real data. Used only by tests and the opt-in dev fixture mode.
import type { AiProvider, Analysis, Estimate } from "@/lib/v1/types"
import { FX_EV_INTEL, FX_EV_SNAPSHOT, FX_INV_ID, FX_SHA } from "@/features/investigations/__fixtures__/investigation"

export const fxProviders: AiProvider[] = [
  {
    id: "prov_local",
    name: "Fixture local model",
    kind: "openai_compatible",
    locality: "local",
    endpoint_host: "127.0.0.1:11434",
    enabled: true,
    has_credential: false,
    default_model: "fixture-model-7b",
    models: ["fixture-model-7b"],
    pricing: { input_per_mtok: null, output_per_mtok: null, currency: "USD" },
    limits: { timeout_s: 120, max_output_tokens: 1024 },
  },
  {
    id: "prov_cloud",
    name: "Fixture cloud provider",
    kind: "openai_compatible",
    locality: "cloud",
    endpoint_host: "api.cloud.example",
    enabled: true,
    has_credential: true,
    default_model: "fixture-large",
    models: null,
    pricing: { input_per_mtok: null, output_per_mtok: null, currency: "USD" },
    limits: { timeout_s: 60, max_output_tokens: 2048 },
  },
]

export const fxPreviewText = [
  "process: fixture-sample.exe",
  "path: C:\\Users\\<user>\\AppData\\Local\\Temp\\fixture-sample.exe",
  "command line: <redacted>",
  "signature: NotSigned",
  "host: <computer>",
].join("\n")

export const fxEstimateLocal: Estimate = {
  input_tokens: 1800,
  output_tokens: 600,
  cost: null,
  price_known: false,
  currency: "USD",
  seconds: 25,
  locality: "local",
  requires_approval: false,
  approval_action: null,
  transfer_preview: { payload_digest: "d".repeat(64), fields_sent: ["process.name", "process.path", "signature"], fields_redacted: ["process.cmd", "host"], preview_text: fxPreviewText },
}

export const fxEstimateCloud: Estimate = {
  ...fxEstimateLocal,
  locality: "cloud",
  requires_approval: true,
  approval_action: "ai.cloud_transfer",
  seconds: null,
}

export const fxAnalysis: Analysis = {
  id: "an_0190a0b0c0d0e0f00112233445566",
  investigation_id: FX_INV_ID,
  kind: "ai.explain",
  evidence_digest: "e".repeat(64),
  provider_id: "prov_local",
  model: "fixture-model-7b",
  prompt_version: "explain-v1",
  config_digest: "f".repeat(64),
  cached: false,
  usage: { input_tokens: 1750, output_tokens: 540, cost: null, price_known: false },
  result: {
    verdict: "suspicious",
    confidence: "medium",
    summary: "Unsigned binary started from a temporary folder with a URL argument.",
    claims: [
      { text: "The binary is unsigned.", stance: "supports", evidence_refs: [FX_EV_SNAPSHOT] },
      { text: "A reputation provider reports no detections.", stance: "contradicts", evidence_refs: [FX_EV_INTEL] },
    ],
    contrary_evidence: [{ text: "No outbound connections were observed.", evidence_refs: [FX_EV_SNAPSHOT] }],
    unknowns: ["Whether the user downloaded the file intentionally."],
    recommendations: [
      { text: "Run static analysis on the file.", kind: "collect_more" },
      { text: "Watch for new connections from this process.", kind: "monitor" },
    ],
    proposal: {
      type: "rule_exception",
      rule_id: "live_process.unsigned_binary",
      match: { sha256: FX_SHA, path: "C:\\Fixtures\\fixture-sample.exe" },
      expires_in_days: 30,
      rationale: "Fixture rationale: known in-house tool.",
      evidence_refs: [FX_EV_SNAPSHOT],
    },
  },
  status: "completed",
  limitations: ["Model output is a second opinion."],
  created_at: "2026-01-01T00:12:00.000Z",
}
