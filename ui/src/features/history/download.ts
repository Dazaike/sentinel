import type { ExportFormat, ExportResult } from "@/lib/v1/types"

const EXT: Record<ExportFormat, string> = { md: ".md", json: ".json", html: ".html" }

/** Server filename reduced to a plain local name with the extension of the requested format. */
export function safeFilename(name: string, format: ExportFormat): string {
  const base = (name.split(/[\\/]/).pop() ?? "")
    .replace(/[^A-Za-z0-9._-]/g, "_")
    .replace(/^\.+/, "")
    .slice(0, 120)
  const stem = base.replace(/\.[A-Za-z0-9]{1,8}$/, "") || "sentinel-report"
  return stem + EXT[format]
}

/** The minimal DOM surface the download needs (injectable for tests). */
export interface DownloadEnv {
  createAnchor: () => { href: string; download: string; rel: string; click: () => void }
  createObjectURL: (b: Blob) => string
  revokeObjectURL: (u: string) => void
}

const browserEnv = (): DownloadEnv => ({
  createAnchor: () => document.createElement("a"),
  createObjectURL: (b) => URL.createObjectURL(b),
  revokeObjectURL: (u) => URL.revokeObjectURL(u),
})

/**
 * Saves an export as a file. The content goes into a Blob typed `application/octet-stream` (so the browser saves it
 * instead of rendering it, even for HTML reports) behind a detached `<a download>`; it is never inserted into the page.
 */
export function downloadExport(exp: Pick<ExportResult, "content" | "filename">, format: ExportFormat, env: DownloadEnv = browserEnv()): string {
  const name = safeFilename(exp.filename, format)
  const url = env.createObjectURL(new Blob([exp.content], { type: "application/octet-stream" }))
  try {
    const a = env.createAnchor()
    a.href = url
    a.download = name
    a.rel = "noopener"
    a.click()
  } finally {
    setTimeout(() => env.revokeObjectURL(url), 0)
  }
  return name
}
