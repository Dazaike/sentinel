import { describe, expect, test } from "bun:test"
import { getInvestigation, listInvestigations } from "./api"
import { buildUrl } from "./client"
import { describeError, parseErrorEnvelope, V1Error } from "./errors"
import { fakeClient, jsonResponse, TEST_TOKEN } from "./testkit"
import { investigation } from "./types"
import { arr, int, obj, oneOf, optional, parse, str, InvalidResponseError } from "./validate"
import { fxInvestigation } from "@/features/investigations/__fixtures__/investigation"

describe("auth", () => {
  test("sends the token in X-Token, never in the URL", async () => {
    const { client, calls } = fakeClient(() => jsonResponse(200, { items: [], page: { limit: 50, offset: 0, total: 0 } }))
    await listInvestigations({ status: "open", limit: 50 }, {}, client)
    expect(calls).toHaveLength(1)
    expect(calls[0].headers["x-token"]).toBe(TEST_TOKEN)
    expect(calls[0].url).toBe("/api/v1/investigations?status=open&limit=50")
    expect(calls[0].url.includes(TEST_TOKEN)).toBe(false)
  })

  test("refuses to send credentials in a query string", async () => {
    const { client, calls } = fakeClient(() => jsonResponse(200, {}))
    await expect(client.get("/jobs", obj({}), { query: { token: "x" } })).rejects.toThrow("credentials in the URL")
    await expect(client.get("/jobs", obj({}), { query: { q: TEST_TOKEN } })).rejects.toThrow("credentials in the URL")
    expect(calls).toHaveLength(0)
  })

  test("POST sends JSON with content type", async () => {
    const { client, calls } = fakeClient(() => jsonResponse(201, fxInvestigation))
    await client.post("/investigations", { target: { type: "process", pid: 1 } }, investigation)
    expect(calls[0].method).toBe("POST")
    expect(calls[0].headers["content-type"]).toBe("application/json")
    expect(calls[0].body).toEqual({ target: { type: "process", pid: 1 } })
  })

  test("empty query values are dropped", () => {
    expect(buildUrl("/api/v1", "/audit", { category: "", action: undefined, limit: 50 })).toBe("/api/v1/audit?limit=50")
  })
})

describe("error envelope", () => {
  test("parses code, message, request id and details", async () => {
    const { client } = fakeClient(() =>
      jsonResponse(403, { error: { code: "approval_invalid", message: "approval invalid", request_id: "req_1", details: { reason: "expired" } } }),
    )
    const err = await client.get("/approvals/apv_1", obj({})).catch((e) => e)
    expect(err).toBeInstanceOf(V1Error)
    expect(err.code).toBe("approval_invalid")
    expect(err.status).toBe(403)
    expect(err.requestId).toBe("req_1")
    expect(err.reason).toBe("expired")
    expect(describeError(err).message).toBe("The approval cannot be used: it expired.")
  })

  test("non-envelope and non-JSON errors become http_error without leaking bodies", () => {
    expect(parseErrorEnvelope(500, { error: "boom" }, "req_h").code).toBe("http_error")
    expect(parseErrorEnvelope(500, { error: "boom" }, "req_h").message).toBe("boom")
    expect(parseErrorEnvelope(502, "<html>proxy</html>", null).message).toBe("HTTP 502")
    expect(parseErrorEnvelope(400, { error: { code: "Bad Code!", message: "x" } }, null).code).toBe("http_error")
  })

  test("non-JSON error body", async () => {
    const { client } = fakeClient(() => new Response("<html>nope</html>", { status: 502 }))
    const err = await client.get("/health", obj({})).catch((e) => e)
    expect(err.code).toBe("http_error")
    expect(err.status).toBe(502)
  })

  test("network failure is a typed error", async () => {
    const { client } = fakeClient(() => {
      throw new TypeError("Failed to fetch")
    })
    const err = await client.get("/health", obj({})).catch((e) => e)
    expect(err.code).toBe("network_error")
  })

  test("abort is a typed error", async () => {
    const { client } = fakeClient(() => {
      throw new DOMException("aborted", "AbortError")
    })
    const err = await client.get("/health", obj({})).catch((e) => e)
    expect(err.code).toBe("aborted")
  })
})

describe("response validation", () => {
  test("a valid investigation passes and extra fields are ignored", async () => {
    const { client } = fakeClient(() => jsonResponse(200, { ...fxInvestigation, extra_field_added_later: 1 }))
    const inv = await getInvestigation("inv_x", {}, client)
    expect(inv.id).toBe(fxInvestigation.id)
    expect("extra_field_added_later" in inv).toBe(false)
  })

  test("a renamed or mistyped field becomes invalid_response with its path", async () => {
    const bad = { ...fxInvestigation, rule_severity: { ...fxInvestigation.rule_severity, level: "high" } }
    const { client } = fakeClient(() => jsonResponse(200, bad))
    const err = await getInvestigation("inv_x", {}, client).catch((e) => e)
    expect(err.code).toBe("invalid_response")
    expect(err.message).toContain("$.rule_severity.level")
    expect(describeError(err).message).toContain("unexpected shape")
  })

  test("unknown enum values are rejected, not rendered", async () => {
    const { client } = fakeClient(() => jsonResponse(200, { ...fxInvestigation, status: "deleted" }))
    const err = await getInvestigation("inv_x", {}, client).catch((e) => e)
    expect(err.code).toBe("invalid_response")
  })

  test("a non-JSON success body is invalid_response", async () => {
    const { client } = fakeClient(() => new Response("<html>", { status: 200 }))
    const err = await client.get("/health", obj({})).catch((e) => e)
    expect(err.code).toBe("invalid_response")
  })

  test("validator primitives", () => {
    const c = obj({ a: int, b: optional(str), c: arr(oneOf(["x", "y"] as const)) })
    expect(parse(c, { a: 1, c: ["x"] })).toEqual({ a: 1, c: ["x"] })
    expect(() => parse(c, { a: 1.5, c: [] })).toThrow(InvalidResponseError)
    expect(() => parse(c, { a: 1, c: ["z"] })).toThrow("$.c[0]")
    expect(() => parse(c, null)).toThrow("expected object")
  })
})
