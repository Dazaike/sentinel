/**
 * Visible bidi controls (QA-37). Untrusted text such as `invoice\u202Efdp.exe` would otherwise display as
 * `invoiceexe.pdf`. Each embedding, override, isolate and mark character is shown as `⟨U+XXXX⟩` instead.
 * No dependencies: the JSX runtime (./jsx-runtime.ts) calls this for every element.
 */
const CONTROLS = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/
const CONTROLS_G = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g

export const hasBidiControls = (s: string) => CONTROLS.test(s)

/** `s` with every bidi control replaced by a visible `⟨U+XXXX⟩` marker; `s` itself when it has none. */
export function showControls(s: string): string {
  if (!CONTROLS.test(s)) return s
  return s.replace(CONTROLS_G, (c) => `⟨U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}⟩`)
}

const MARKERS_G = /⟨U\+(061C|200E|200F|202[A-E]|206[6-9])⟩/g

/**
 * Inverse of `showControls`, for editable fields that display untrusted text (QA-39): the field shows
 * `showControls(value)` and maps every edit back through this, so the value kept and submitted stays exact. Only the
 * markers `showControls` emits are mapped; a path that literally contains such marker text cannot be told apart.
 */
export function restoreControls(s: string): string {
  if (!s.includes("⟨U+")) return s
  return s.replace(MARKERS_G, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)))
}

/** DOM attributes whose value is displayed text. Never `value`, `defaultValue`, `href` or `download`. */
const TEXT_ATTRS = ["title", "aria-label", "aria-description", "aria-roledescription", "aria-valuetext", "alt", "placeholder"] as const

/**
 * Element text: strings (also inside arrays) mapped; anything else, and an unchanged array, returned as is. Exported
 * for wrappers that hand text to third-party components (Radix titles, descriptions, tooltips), whose own DOM
 * elements are not created through this runtime.
 */
export function displayText<T>(c: T): T {
  return childText(c) as T
}

function childText(c: unknown): unknown {
  if (typeof c === "string") return showControls(c)
  if (!Array.isArray(c)) return c
  let out: unknown[] | null = null
  for (let i = 0; i < c.length; i++) {
    const v = childText(c[i])
    if (v !== c[i]) {
      out ??= c.slice()
      out[i] = v
    }
  }
  return out ?? c
}

/**
 * Props for a DOM (host) element with displayed text made safe. Component props are never touched (their values may
 * be copied, compared or sent), and nothing is allocated unless a string actually contains a control.
 */
export function displayProps<P>(type: unknown, props: P): P {
  if (typeof type !== "string" || props === null || typeof props !== "object") return props
  const p = props as Record<string, unknown>
  let out: Record<string, unknown> | null = null
  if ("children" in p) {
    const c = childText(p.children)
    if (c !== p.children) out = { ...p, children: c }
  }
  for (const a of TEXT_ATTRS) {
    const v = p[a]
    if (typeof v === "string" && CONTROLS.test(v)) {
      out ??= { ...p }
      out[a] = showControls(v)
    }
  }
  return (out ?? props) as P
}
