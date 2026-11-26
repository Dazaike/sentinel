import { parseErrorEnvelope, toV1Error, V1Error } from "./errors"
import { InvalidResponseError, parse, type Check } from "./validate"

/** Same token the legacy dashboard uses; server.py injects it into the served index.html. */
export function readToken(): string {
  if (typeof document === "undefined") return ""
  return document.querySelector<HTMLMetaElement>('meta[name="sentinel-token"]')?.content ?? ""
}

export type FetchLike = (url: string, init: RequestInit) => Promise<Response>

export interface ClientOptions {
  token: string
  /** Defaults to `/api/v1` (same origin). */
  base?: string
  fetch?: FetchLike
}

export type Query = Record<string, string | number | boolean | null | undefined>

export interface RequestOpts {
  signal?: AbortSignal
  query?: Query
  headers?: Record<string, string>
}

// Mirrors the server's own check (foundation §5 step 3): auth never travels in a URL.
const FORBIDDEN_PARAMS = new Set(["token", "access_token", "x-token", "x_token", "authorization", "bearer", "auth_token"])

export function buildUrl(base: string, path: string, query?: Query): string {
  if (!path.startsWith("/")) throw new V1Error("http_error", "path must start with /")
  const qs = new URLSearchParams()
  for (const [k, v] of Object.entries(query ?? {})) {
    if (v === undefined || v === null || v === "") continue
    qs.set(k, String(v))
  }
  const s = qs.toString()
  return base + path + (s ? "?" + s : "")
}

export class V1Client {
  readonly base: string
  private readonly token: string
  private readonly fetchImpl: FetchLike

  constructor(opts: ClientOptions) {
    this.token = opts.token
    this.base = opts.base ?? "/api/v1"
    this.fetchImpl = opts.fetch ?? ((u, i) => fetch(u, i))
  }

  private assertNoTokenInUrl(url: string) {
    const q = url.includes("?") ? url.slice(url.indexOf("?") + 1) : ""
    const names = [...new URLSearchParams(q).keys()].map((k) => k.toLowerCase())
    if (names.some((n) => FORBIDDEN_PARAMS.has(n)) || (this.token.length >= 8 && url.includes(this.token)))
      throw new V1Error("token_in_url_refused", "Refusing to send a request with credentials in the URL")
  }

  /** Low-level request with auth headers. Resolves with the raw Response (any status). */
  async raw(method: "GET" | "POST", path: string, opts: RequestOpts & { body?: unknown } = {}): Promise<Response> {
    const url = buildUrl(this.base, path, opts.query)
    this.assertNoTokenInUrl(url)
    const headers: Record<string, string> = { "X-Token": this.token, Accept: "application/json", ...opts.headers }
    let body: string | Blob | undefined
    if (method === "POST" && opts.body instanceof Blob) {
      headers["Content-Type"] = "application/octet-stream"
      body = opts.body
    } else if (method === "POST") {
      headers["Content-Type"] = "application/json"
      body = JSON.stringify(opts.body ?? {})
    }
    try {
      return await this.fetchImpl(url, { method, headers, body, signal: opts.signal, credentials: "same-origin", cache: "no-store" })
    } catch (e) {
      throw toV1Error(e)
    }
  }

  private async handle<T>(r: Response, check: Check<T>): Promise<T> {
    const requestId = r.headers.get("X-Request-Id")
    let text: string
    try {
      text = await r.text()
    } catch (e) {
      throw toV1Error(e)
    }
    let json: unknown = undefined
    if (text) {
      try {
        json = JSON.parse(text)
      } catch {
        if (!r.ok) throw new V1Error("http_error", `HTTP ${r.status}`, { status: r.status, requestId })
        throw new V1Error("invalid_response", "$: body is not JSON", { status: r.status, requestId })
      }
    }
    if (!r.ok) throw parseErrorEnvelope(r.status, json, requestId)
    try {
      return parse(check, json)
    } catch (e) {
      if (e instanceof InvalidResponseError) throw new V1Error("invalid_response", e.message, { status: r.status, requestId, details: { path: e.path } })
      throw e
    }
  }

  async get<T>(path: string, check: Check<T>, opts: RequestOpts = {}): Promise<T> {
    return this.handle(await this.raw("GET", path, opts), check)
  }

  async post<T>(path: string, body: unknown, check: Check<T>, opts: RequestOpts = {}): Promise<T> {
    return this.handle(await this.raw("POST", path, { ...opts, body }), check)
  }

  /** Binary upload (`application/octet-stream`); the server streams it to disk. Used for drag-and-drop files. */
  async upload<T>(path: string, file: Blob, check: Check<T>, opts: RequestOpts = {}): Promise<T> {
    return this.handle(await this.raw("POST", path, { ...opts, body: file }), check)
  }
}

let current: V1Client | null = null

/** The app-wide client. Tests construct their own `V1Client` with a fake fetch. */
export function v1(): V1Client {
  current ??= new V1Client({ token: readToken() })
  return current
}

/** Dev-only seam: the opt-in fixture mode swaps the transport. Never called in production paths. */
export function setV1Client(c: V1Client) {
  current = c
}
