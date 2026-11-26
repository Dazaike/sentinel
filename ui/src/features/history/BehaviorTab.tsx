/**
 * Behavior of the investigation's file in the sandbox (docs/api/sandbox.md): stored `sandbox.report` evidence and the
 * sessions that belong to this investigation or its registered file. Execution is disabled in this release, so this is
 * usually empty or shows blocked sessions; it never implies that a quiet session means a clean file.
 */
import { useMemo, useState } from "react"
import { Unavailable, ErrorNotice, Loading, Muted, H3, Tag } from "@/features/shared/kit"
import { useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { getSandboxStatus, listSandboxSessions } from "@/lib/v1/api"
import type { Evidence } from "@/lib/v1/types"
import { artifactHints } from "@/features/investigations/evidence"
import { QUIET_NOT_CLEAN, ReportView, SessionDetail, SessionStateTag } from "@/features/sandbox/session"
import { sandboxReports } from "./logic"

export function BehaviorTab({ investigationId, targetArtifactId, evidence }: { investigationId: string; targetArtifactId: string | null; evidence: Evidence[] }) {
  const artifactIds = useMemo(() => {
    const ids = new Set(artifactHints(evidence).artifactIds)
    if (targetArtifactId) ids.add(targetArtifactId)
    return ids
  }, [evidence, targetArtifactId])
  const reports = useMemo(() => sandboxReports(evidence), [evidence])
  const status = useV1Query("sbx-status", (signal) => getSandboxStatus({ signal }))
  const sessions = useV1Query("sbx-sessions-all", (signal) => listSandboxSessions({ limit: 200 }, { signal }))
  const mine = (sessions.data?.items ?? []).filter((s) => s.investigation_id === investigationId || artifactIds.has(s.artifact_id))
  const [open, setOpen] = useState<string | null>(null)
  if (status.error?.status === 404 || sessions.error?.status === 404)
    return <Unavailable title="Behavior analysis is not available" reason="The sandbox package is not installed in this Sentinel build." />
  return (
    <div className="grid gap-2 text-xs">
      {status.data && !status.data.execution.available && (
        <Unavailable title="Sample execution is unavailable" reason={status.data.execution.reason ?? "The server reports execution as unavailable."} />
      )}
      <p className="text-muted-foreground">{QUIET_NOT_CLEAN}</p>
      {status.error && <ErrorNotice error={status.error} onRetry={status.reload} />}
      {sessions.error && <ErrorNotice error={sessions.error} onRetry={sessions.reload} />}
      {(status.loading || sessions.loading) && !sessions.data && <Loading label="Loading sandbox sessions…" />}
      <H3>Stored reports ({reports.length})</H3>
      {reports.length ? (
        reports.map((r) => (
          <section key={r.evidenceId} aria-label={`Report ${r.evidenceId}`} className="rounded-lg border px-3 py-2.5">
            <div className="mb-1 font-mono text-[11px] text-muted-foreground">evidence {r.evidenceId}</div>
            <ReportView report={r.report} />
          </section>
        ))
      ) : (
        <Muted>No sandbox report is attached to this investigation.</Muted>
      )}
      <H3>Sessions for this investigation or its file ({mine.length})</H3>
      {sessions.data && !mine.length && (
        <Muted>No sandbox session exists for this investigation{artifactIds.size ? " or its registered file" : " (register its file in the Static tab first)"}. Preflight checks are in Sandbox lab.</Muted>
      )}
      {mine.length > 0 && (
        <ul className="grid gap-1">
          {mine.map((s) => (
            <li key={s.id}>
              <button type="button" aria-expanded={open === s.id} className="flex w-full flex-wrap items-center gap-2 rounded-md px-2 py-1 text-left hover:bg-muted/60" onClick={() => setOpen(open === s.id ? null : s.id)}>
                <SessionStateTag state={s.state} />
                <span className="font-mono">{s.id}</span>
                <span className="text-muted-foreground">
                  {s.backend_id} · {fmtTime(s.created_at)}
                </span>
                {s.investigation_id !== investigationId && <Tag>same file, other investigation</Tag>}
              </button>
            </li>
          ))}
        </ul>
      )}
      {sessions.data && sessions.data.page.total !== null && sessions.data.page.total > sessions.data.items.length && (
        <Muted>Only the newest {sessions.data.items.length} of {sessions.data.page.total} sessions were checked.</Muted>
      )}
      {open && <SessionDetail key={open} sessionId={open} status={status.data} onChanged={sessions.reload} />}
    </div>
  )
}
