// SYNTHETIC TEST FIXTURE — not real data. Used only by tests and the opt-in dev fixture mode.
import type { IntelProvider, IntelSource, Research } from "@/lib/v1/types"
import { FX_SHA, HOSTILE_URL } from "@/features/investigations/__fixtures__/investigation"

export const fxIntelProviders: IntelProvider[] = [
  { id: "fx_rep", name: "Fixture reputation", indicator_types: ["sha256", "ip", "domain"], configured: true, has_credential: true, enabled: true, ttl_s: 86400, terms_note: "Fixture provider; no real requests." },
  { id: "fx_off", name: "Fixture disabled", indicator_types: ["sha256"], configured: false, has_credential: false, enabled: false, ttl_s: null, terms_note: "" },
]

export const fxResearch: Research = {
  id: "rs_0190a0b0c0d0e0f00112233445566",
  status: "partial",
  items: [
    {
      indicator: { type: "sha256", value: FX_SHA },
      provider: "fx_rep",
      status: "ok",
      fetched_at: "2026-01-01T00:05:00.000Z",
      expires_at: "2099-01-02T00:05:00.000Z",
      stale: false,
      summary: { detections: 0, first_seen: "2025-12-01", note: HOSTILE_URL },
      source_ids: ["src_0190a0b0c0d0e0f00112233445566"],
    },
    {
      indicator: { type: "ip", value: "93.184.216.34" },
      provider: "fx_rep",
      status: "rate_limited",
      fetched_at: null,
      expires_at: null,
      stale: false,
      summary: {},
      source_ids: [],
    },
    {
      indicator: { type: "domain", value: "cdn.example.net" },
      provider: "fx_rep",
      status: "stale",
      fetched_at: "2025-12-01T00:00:00.000Z",
      expires_at: "2025-12-02T00:00:00.000Z",
      stale: true,
      summary: { category: "cdn" },
      source_ids: [],
    },
  ],
  contradictions: [],
  limitations: ["One provider was rate limited; its result is missing."],
}

export const fxSources: IntelSource[] = [
  {
    id: "src_0190a0b0c0d0e0f00112233445566",
    provider: "fx_rep",
    url: "https://reputation.example/file/" + FX_SHA,
    title: "Fixture reputation report",
    retrieved_at: "2026-01-01T00:05:00.000Z",
    published_at: null,
    excerpt: "No detections. <b>not bold</b>",
    digest: "9".repeat(64),
    trust_class: "external_claim",
    evidence_refs: [],
  },
]
