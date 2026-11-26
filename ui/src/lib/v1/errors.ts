/**
 * Typed v1 errors. The server's error envelope is
 * `{"error": {"code", "message", "request_id", "details"?}}`; anything else (network failure, a
 * non-JSON body, a response that fails validation) is mapped to a client-side code so the UI can always
 * render `code`, a safe `message` and, when present, the `request_id`.
 */

export type ClientErrorCode = "network_error" | "http_error" | "invalid_response" | "aborted" | "token_in_url_refused"

export class V1Error extends Error {
  readonly code: string
  readonly status: number | null
  readonly requestId: string | null
  readonly details: Record<string, unknown> | null

  constructor(code: string, message: string, opts: { status?: number | null; requestId?: string | null; details?: Record<string, unknown> | null } = {}) {
    super(message)
    this.name = "V1Error"
    this.code = code
    this.status = opts.status ?? null
    this.requestId = opts.requestId ?? null
    this.details = opts.details ?? null
  }

  /** Reason detail some codes carry, e.g. `approval_invalid` → `expired`. */
  get reason(): string | null {
    const r = this.details?.reason
    return typeof r === "string" ? r : null
  }
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v)

/** Turns a failed HTTP response body into a V1Error. Never throws. */
export function parseErrorEnvelope(status: number, body: unknown, requestIdHeader: string | null): V1Error {
  const e = isObj(body) ? body.error : undefined
  if (isObj(e) && typeof e.code === "string" && /^[a-z][a-z0-9_]{0,63}$/.test(e.code)) {
    const message = typeof e.message === "string" && e.message ? e.message.slice(0, 1000) : e.code
    const requestId = typeof e.request_id === "string" ? e.request_id : requestIdHeader
    return new V1Error(e.code, message, { status, requestId, details: isObj(e.details) ? e.details : null })
  }
  // Legacy-style `{"error": "text"}` or a proxy page: keep only a short safe description.
  const legacy = isObj(body) && typeof body.error === "string" ? body.error.slice(0, 300) : null
  return new V1Error("http_error", legacy ?? `HTTP ${status}`, { status, requestId: requestIdHeader })
}

export function toV1Error(e: unknown): V1Error {
  if (e instanceof V1Error) return e
  if (e instanceof DOMException && e.name === "AbortError") return new V1Error("aborted", "Request cancelled")
  if (e instanceof Error && e.name === "AbortError") return new V1Error("aborted", "Request cancelled")
  return new V1Error("network_error", "Sentinel is not reachable")
}

export const isAborted = (e: unknown) => e instanceof V1Error && e.code === "aborted"

const TITLES: Record<string, string> = {
  feature_unavailable: "Not available",
  v1_unavailable: "Investigation service unavailable",
  approval_required: "Approval required",
  approval_invalid: "Approval no longer valid",
  budget_exceeded: "Budget exceeded",
  rate_limited: "Rate limited",
  queue_full: "Too much work queued",
  outbound_blocked: "Network request blocked",
  artifact_changed: "File changed since it was registered",
  conflict: "Changed elsewhere",
  validation_failed: "Request rejected",
  not_found: "Not found",
  unauthorized: "Not authorized",
  network_error: "Sentinel is not reachable",
  invalid_response: "Unexpected response",
  upstream_timeout: "Provider timed out",
  upstream_error: "Provider error",
  payload_too_large: "File too large",
}

const APPROVAL_REASONS: Record<string, string> = {
  expired: "it expired",
  consumed: "it was already used",
  changed: "the data it covers changed",
  stale: "settings changed after it was issued",
  wrong_scope: "it was issued for a different item",
  wrong_action: "it was issued for a different action",
  wrong_session: "Sentinel restarted since it was issued",
  binding_mismatch: "the request no longer matches what you approved",
  action_disabled: "the action is disabled",
  not_found: "it does not exist",
}

/** 409 `conflict` reasons (rules, docs/api/rules.md §2) and 402 `budget_exceeded` reasons (AI) with what to do next. */
const CONFLICT_REASONS: Record<string, string> = {
  not_open: "This proposal was already decided. Reload to see its current status.",
  proposal_expired: "This proposal expired (pending proposals expire after 7 days). Submit it again if it is still needed.",
  stale_preview: "The preview is missing, expired (15 minutes) or outdated. Preview the proposal again, then accept.",
  rule_revision_changed: "The rules changed since the preview (another exception was accepted, rolled back or expired). Preview again.",
  duplicate_exception: "An active exception for this rule and file hash already exists.",
  not_active: "This exception is no longer active, so there is nothing to roll back.",
  unknown_rule: "The proposal's rule no longer exists or can no longer take exceptions.",
  insufficient_budget: "The budget is too small for this run (fewer than 256 output tokens fit). Raise the budget.",
  price_unknown: "A cost budget is set but this model's price is unknown, so the cost cannot be capped. Use a token budget or set a price.",
  // deep (docs/api/deep.md §1)
  static_analysis_required: "Run static analysis on these exact bytes first (Static tab), then try again.",
  // sandbox (docs/api/sandbox.md §1)
  preflight_used: "This preflight already backs a session. Run a new preflight.",
  preflight_expired: "The preflight expired (10 minutes). Run a new preflight.",
  preflight_blocked: "The preflight is blocked, so no session can start from it.",
  invalid_state: "The session is not in a state that allows this action. Reload it.",
  config_changed: "The sandbox configuration changed since the preflight. Run a new preflight.",
  unreconciled_sessions: "An interrupted session must be reconciled or cleaned up first.",
  instance_may_exist: "The sandbox instance may still exist. Use cleanup instead.",
  state_changed: "The session changed while the request ran. Reload it.",
  session_active: "Another run is using the sandbox box. Stop it first, then try again.",
  // history (docs/api/history.md §2)
  not_draft: "Only a draft baseline can be approved. Reload to see its current status.",
  duplicate: "An identical entry already exists.",
  deleted: "This entry was deleted.",
  content_mismatch: "The stored content no longer matches. Reload and try again.",
}

export interface FieldError {
  path: string
  code: string
  message: string
}

/** `details.errors` of a 422 `validation_failed` (e.g. rule proposal codes such as `rule_not_exceptable`). */
export function fieldErrors(e: unknown): FieldError[] {
  const list = e instanceof V1Error ? e.details?.errors : undefined
  if (!Array.isArray(list)) return []
  return list
    .filter(isObj)
    .slice(0, 20)
    .map((x) => ({ path: typeof x.path === "string" ? x.path : "", code: typeof x.code === "string" ? x.code : "", message: typeof x.message === "string" ? x.message.slice(0, 500) : "" }))
}

/** Display text for any error. `invalid_response` keeps its JSON path so stale/incompatible backends are diagnosable. */
export function describeError(e: unknown): { title: string; message: string; code: string; requestId: string | null; reason: string | null; fields: FieldError[] } {
  const err = toV1Error(e)
  let message = err.message
  if (err.code === "approval_invalid" && err.reason && APPROVAL_REASONS[err.reason]) message = `The approval cannot be used: ${APPROVAL_REASONS[err.reason]}.`
  if ((err.code === "conflict" || err.code === "budget_exceeded") && err.reason && CONFLICT_REASONS[err.reason]) message = CONFLICT_REASONS[err.reason]
  if (err.code === "invalid_response") message = `The server answered in an unexpected shape (${err.message}). The backend may be older or newer than this UI.`
  // sandbox start/stop/cleanup failures carry a plain-language cause in `details.why` (never text from the sample)
  if (err.code === "upstream_error" && typeof err.details?.why === "string" && err.details.why) message = `${message}: ${err.details.why}`
  return { title: TITLES[err.code] ?? "Request failed", message, code: err.code, requestId: err.requestId, reason: err.reason, fields: fieldErrors(err) }
}
