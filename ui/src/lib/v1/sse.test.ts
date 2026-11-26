import { describe, expect, test } from "bun:test"
import { SSEParser } from "./sse"

describe("SSEParser", () => {
  test("parses id/event/data blocks, comments and retry", () => {
    const p = new SSEParser()
    const out = p.feed('retry: 3000\n\n: keep-alive\n\nid: 1\nevent: state\ndata: {"seq":1}\n\nid: 2\nevent: end\ndata: {"state":"completed"}\n\n')
    expect(p.retry).toBe(3000)
    expect(out).toEqual([
      { event: "state", data: '{"seq":1}', id: "1" },
      { event: "end", data: '{"state":"completed"}', id: "2" },
    ])
  })

  test("handles messages split across chunks, including CRLF split between chunks", () => {
    const p = new SSEParser()
    expect(p.feed("id: 7\r")).toEqual([])
    expect(p.feed("\nevent: log\r\nda")).toEqual([])
    expect(p.feed("ta: a\r\ndata: b\r\n\r")).toEqual([{ event: "log", data: "a\nb", id: "7" }])
    expect(p.feed("\n")).toEqual([])
  })

  test("defaults event to message, strips one leading space only, ignores dataless blocks", () => {
    const p = new SSEParser()
    expect(p.feed("event: x\n\ndata:  two spaces\n\n")).toEqual([{ event: "message", data: " two spaces", id: null }])
  })

  test("last event id persists across messages", () => {
    const p = new SSEParser()
    const out = p.feed("id: 4\ndata: a\n\ndata: b\n\n")
    expect(out[1].id).toBe("4")
    expect(p.lastEventId).toBe("4")
  })
})
