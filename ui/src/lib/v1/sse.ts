/**
 * Incremental text/event-stream parser (WHATWG "event stream interpretation"). Used with `fetch`
 * streaming because `EventSource` cannot send the `X-Token` header.
 */

export interface SSEMessage {
  event: string
  data: string
  /** Last event id in effect when this message was dispatched. */
  id: string | null
}

export class SSEParser {
  private buf = ""
  private pendingCR = false
  private data: string[] = []
  private event = ""
  private sawData = false
  lastEventId: string | null = null
  /** Reconnect delay from the last `retry:` field, in ms. */
  retry: number | null = null

  /** Feed a decoded text chunk; returns the messages completed by it. */
  feed(chunk: string): SSEMessage[] {
    const out: SSEMessage[] = []
    let s = chunk
    // A CR at the end of the previous chunk may be the first half of CRLF.
    if (this.pendingCR) {
      this.pendingCR = false
      if (s.startsWith("\n")) s = s.slice(1)
    }
    this.buf += s
    let start = 0
    for (let i = 0; i < this.buf.length; i++) {
      const ch = this.buf[i]
      if (ch !== "\n" && ch !== "\r") continue
      const line = this.buf.slice(start, i)
      if (ch === "\r") {
        if (i + 1 < this.buf.length) {
          if (this.buf[i + 1] === "\n") i++
        } else this.pendingCR = true
      }
      start = i + 1
      const m = this.line(line)
      if (m) out.push(m)
    }
    this.buf = this.buf.slice(start)
    // Guard against a server that never sends a newline.
    if (this.buf.length > 1_048_576) throw new Error("SSE line too long")
    return out
  }

  private line(line: string): SSEMessage | null {
    if (line === "") return this.dispatch()
    if (line.startsWith(":")) return null
    const colon = line.indexOf(":")
    const field = colon === -1 ? line : line.slice(0, colon)
    let value = colon === -1 ? "" : line.slice(colon + 1)
    if (value.startsWith(" ")) value = value.slice(1)
    if (field === "data") {
      this.data.push(value)
      this.sawData = true
    } else if (field === "event") this.event = value
    else if (field === "id") {
      if (!value.includes("\0")) this.lastEventId = value
    } else if (field === "retry") {
      if (/^\d+$/.test(value)) this.retry = Number(value)
    }
    return null
  }

  private dispatch(): SSEMessage | null {
    const had = this.sawData
    const m: SSEMessage = { event: this.event || "message", data: this.data.join("\n"), id: this.lastEventId }
    this.data = []
    this.event = ""
    this.sawData = false
    return had ? m : null
  }
}
