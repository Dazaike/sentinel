import type { SandboxStatus, SandboxSession } from "@/lib/v1/types"

export type StartGate = { enabled: true; reason: null } | { enabled: false; reason: string }

/**
 * Whether the sandbox Start control may be enabled. The server is the authority: it recomputes a live readiness gate
 * (engine running, box read back and matching, limits accepted, policy) at every start, and the control stays disabled
 * whenever the server says execution is unavailable, showing the server's own reason. A preflight, a backend's
 * `execution_enabled` or a session state never override that.
 */
export function sandboxStartGate(status: Pick<SandboxStatus, "execution" | "sessions"> | null | undefined, session: Pick<SandboxSession, "state" | "execution_enabled"> | null | undefined): StartGate {
  if (!status) return { enabled: false, reason: "Sandbox status is not loaded, so starting is not offered." }
  if (!status.execution.available) return { enabled: false, reason: status.execution.reason || "The server reports that sample execution is unavailable." }
  if (!session) return { enabled: false, reason: "Choose a session first." }
  if (!session.execution_enabled) return { enabled: false, reason: "The server reports that execution is not enabled for this session." }
  if (status.sessions.unreconciled.length > 0) return { enabled: false, reason: "An interrupted session must be reconciled or cleaned up first." }
  if (session.state !== "awaiting_approval") return { enabled: false, reason: `Only a session awaiting approval can start; this one is ${session.state.replace(/_/g, " ")}.` }
  return { enabled: true, reason: null }
}

/** States in which the server accepts a scoped stop (sandbox.md state machine). */
export const STOPPABLE: Partial<Record<string, true>> = { prepared: true, awaiting_approval: true, running: true, stopping: true }
/** States from which cleanup may be requested. */
export const CLEANABLE: Partial<Record<string, true>> = { stopped: true, timed_out: true, failed: true, interrupted: true, blocked: true }
