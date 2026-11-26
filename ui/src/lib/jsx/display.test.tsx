// QA-37: bidi controls are shown visibly in displayed text only; values kept in props, inputs, links and the
// clipboard stay exact.
import { describe, expect, test } from "bun:test"
import { isValidElement, type ReactElement, type ReactNode } from "react"
import { renderToStaticMarkup } from "react-dom/server"
import { CopyButton, CopyValue } from "@/features/shared/kit"
import { displayProps, displayText, hasBidiControls, restoreControls, showControls } from "./display"

const RLO = "\u202E"
const spoof = `invoice${RLO}fdp.exe`
const BIDI = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/

describe("showControls", () => {
  test("every embedding, override, isolate and mark character becomes a visible marker", () => {
    const all = "\u061C\u200E\u200F\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069"
    const shown = showControls(`a${all}b`)
    expect(BIDI.test(shown)).toBe(false)
    expect(shown).toBe("a⟨U+061C⟩⟨U+200E⟩⟨U+200F⟩⟨U+202A⟩⟨U+202B⟩⟨U+202C⟩⟨U+202D⟩⟨U+202E⟩⟨U+2066⟩⟨U+2067⟩⟨U+2068⟩⟨U+2069⟩b")
    expect(showControls(spoof)).toBe("invoice⟨U+202E⟩fdp.exe")
  })

  test("text without controls (incl. RTL letters and zero-width joiners) is returned unchanged", () => {
    const s = "שלום مرحبا 👩‍💻 plain.exe"
    expect(showControls(s)).toBe(s)
    expect(hasBidiControls(s)).toBe(false)
  })

  test("restoreControls inverts showControls for editable fields (QA-39); other text is unchanged", () => {
    const all = "\u061C\u200E\u200F\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069"
    expect(restoreControls(showControls(`a${all}b`))).toBe(`a${all}b`)
    expect(restoreControls(showControls(spoof))).toBe(spoof)
    expect(restoreControls(`${showControls(spoof)}x`)).toBe(`${spoof}x`) // an edit after the marker
    for (const s of ["C:\\plain\\a.exe", "⟨U+0041⟩", "⟨U+202e⟩", "⟨U+202E", "U+202E⟩"]) expect(restoreControls(s)).toBe(s)
  })
})

describe("displayProps (JSX runtime mapping)", () => {
  test("fast path: props without controls are the same object", () => {
    const p = { children: ["a", 1, "b"], title: "t", className: "x" }
    expect(displayProps("span", p)).toBe(p)
  })

  test("host text and text attributes are mapped; value, defaultValue, href and download stay raw", () => {
    const p = { children: ["x ", spoof], title: spoof, "aria-label": spoof, value: spoof, defaultValue: spoof, href: spoof, download: spoof }
    const out = displayProps("a", p)
    expect(out).not.toBe(p)
    expect(out.children).toEqual(["x ", "invoice⟨U+202E⟩fdp.exe"])
    expect(out.title).toBe("invoice⟨U+202E⟩fdp.exe")
    expect(out["aria-label"]).toBe("invoice⟨U+202E⟩fdp.exe")
    expect([out.value, out.defaultValue, out.href, out.download]).toEqual([spoof, spoof, spoof, spoof])
    expect(p.title).toBe(spoof) // input props are not mutated
  })

  test("component props are never touched", () => {
    const p = { children: spoof, value: spoof, title: spoof }
    expect(displayProps(CopyButton, p)).toBe(p)
  })

  test("displayText (Radix title/description/tooltip wrappers) maps strings only and keeps unchanged arrays", () => {
    const el = <b>x</b>
    const mapped = displayText(["a ", spoof, el])
    expect(mapped).toEqual(["a ", "invoice⟨U+202E⟩fdp.exe", el])
    expect((mapped as unknown[])[2]).toBe(el)
    const plain = ["a", el]
    expect(displayText(plain)).toBe(plain)
  })

  test("rendered markup: text and title visible, input value exact", () => {
    const m = renderToStaticMarkup(
      <p title={spoof}>
        {spoof}
        <input readOnly value={spoof} />
      </p>,
    )
    expect(m).toContain('title="invoice⟨U+202E⟩fdp.exe"')
    expect(m).toContain(">invoice⟨U+202E⟩fdp.exe<")
    expect(m).toContain(`value="${spoof}"`)
  })
})

describe("CopyValue", () => {
  const find = (n: ReactNode, type: unknown): ReactElement<Record<string, unknown>> | null => {
    if (Array.isArray(n)) {
      for (const c of n) {
        const f = find(c, type)
        if (f) return f
      }
      return null
    }
    if (!isValidElement<Record<string, unknown>>(n)) return null
    if (n.type === type) return n
    return find(n.props.children as ReactNode, type)
  }

  test("shows the controls, labels the value and copies the exact raw value", () => {
    const m = renderToStaticMarkup(<CopyValue value={spoof} />)
    expect(BIDI.test(m)).toBe(false)
    expect(m).toContain("invoice⟨U+202E⟩fdp.exe")
    expect(m).toContain("direction controls")
    const btn = find(CopyValue({ value: spoof }), CopyButton)
    expect(btn?.props.value).toBe(spoof)
    expect(btn?.props.label).toBe("Copy exact value (includes the direction controls)")
  })

  test("a plain value has no extra label and copies as is", () => {
    const m = renderToStaticMarkup(<CopyValue value="C:\\a.exe" />)
    expect(m).not.toContain("direction controls")
    expect(find(CopyValue({ value: "C:\\a.exe" }), CopyButton)?.props.value).toBe("C:\\a.exe")
  })
})
