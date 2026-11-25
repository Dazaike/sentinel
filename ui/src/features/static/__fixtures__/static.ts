// SYNTHETIC TEST FIXTURE — not real data. Used only by tests and the opt-in dev fixture mode.
import type { Artifact, Capability, StaticImport, StaticResult, StaticString, Tool } from "@/lib/v1/types"
import { FX_SHA, HOSTILE_URL } from "@/features/investigations/__fixtures__/investigation"

export const FX_ART_ID = "art_0190a0b0c0d0e0f0011223344556"

export const fxArtifact: Artifact = {
  id: FX_ART_ID,
  sha256: FX_SHA,
  size: 48128,
  format: "pe",
  display_name: "fixture-sample.exe",
  path: "C:\\Fixtures\\fixture-sample.exe",
  status: "valid",
  registered_at: "2026-01-01T00:01:00.000Z",
  last_verified_at: "2026-01-01T00:01:00.000Z",
  limitations: [],
}

export const fxStatic: StaticResult = {
  artifact_id: FX_ART_ID,
  sha256: FX_SHA,
  level: "basic",
  status: "completed",
  format: "pe",
  pe: {
    machine: "AMD64",
    arch: "x64",
    timestamp: "2025-11-30T12:00:00Z",
    subsystem: "windows_cui",
    is_dll: false,
    entry_point: "0x1400",
    image_base: "0x140000000",
    sections: [
      { name: ".text", virtual_size: 20480, raw_size: 20480, entropy: 6.1, characteristics: ["code", "execute", "read"] },
      { name: ".rdata", virtual_size: 8192, raw_size: 8192, entropy: 4.3, characteristics: ["initialized_data", "read"] },
      { name: "UPX1", virtual_size: 16384, raw_size: 16384, entropy: 7.9, characteristics: ["execute", "read", "write"] },
    ],
    import_count: 3,
    export_count: 0,
    overlay_size: 0,
    resources: { count: 2, types: ["RT_ICON", "RT_MANIFEST"] },
  },
  signature: { status: "unsigned", signer: null, limitations: [] },
  packing: { suspected: true, reasons: ["section name UPX1", "high entropy executable section"] },
  tools: [{ id: "builtin-pe", version: "1", status: "ok" }],
  limitations: ["Static features only; behaviour was not observed."],
  created_at: "2026-01-01T00:02:00.000Z",
}

export const fxStrings: StaticString[] = [
  { offset: 0x2010, encoding: "ascii", kind: "url", value: HOSTILE_URL },
  { offset: 0x2080, encoding: "utf16le", kind: "path", value: "C:\\Windows\\Temp\\drop.bin" },
  { offset: 0x20c0, encoding: "ascii", kind: "registry", value: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" },
  { offset: 0x2100, encoding: "ascii", kind: "plain", value: "<script>alert(1)</script>" },
]

export const fxImports: StaticImport[] = [
  { dll: "KERNEL32.dll", name: "CreateProcessW" },
  { dll: "WININET.dll", name: "InternetOpenUrlW" },
  { dll: "ADVAPI32.dll", name: null, ordinal: 12 },
]

export const fxCapabilities: Capability[] = [
  {
    id: "cap_net_download",
    category: "network",
    name: "Download from URL",
    basis: "imported",
    confidence: "medium",
    evidence: [{ type: "import", value: "WININET.dll!InternetOpenUrlW" }],
    description: "Imports an API that can fetch a URL. Imported does not mean used.",
  },
  {
    id: "cap_persist_run",
    category: "persistence",
    name: "Run key reference",
    basis: "referenced",
    confidence: "low",
    evidence: [{ type: "string", value: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" }],
    description: "",
  },
]

export const fxTools: Tool[] = [
  { id: "builtin-pe", name: "Built-in PE parser", configured: true, available: true, version: "1", status: "ok", reason: null },
  { id: "capa", name: "capa", configured: false, available: false, version: null, status: "not configured", reason: "Set the path to capa.exe to enable capability rules." },
]
