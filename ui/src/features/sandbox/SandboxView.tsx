/**
 * Sandbox lab (docs/api/sandbox.md): a setup checklist (installed → engine running → safe box ready → you accept the
 * limits), a three-step run flow (choose a file → check and run → results in plain language) and, behind "Advanced",
 * the backends, the status panel and earlier runs. Sandboxie shares the host kernel: nothing here claims VM-grade isolation.
 */
import { useCallback, useEffect, useState } from "react"
import { RefreshIcon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PageTitle, PlainHead, rowClass } from "@/components/common"
import { DL, ErrorNotice, Limitations, Loading, Muted, nativeSelectClass, Pager, Tag, Unavailable } from "@/features/shared/kit"
import { useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { getSandboxStatus, listSandboxBackends, listSandboxSessions } from "@/lib/v1/api"
import { SESSION_STATES, type SandboxBackend, type SandboxCheck, type SandboxStatus } from "@/lib/v1/types"
import { RunFlow } from "./RunFlow"
import { CoverageGrid, SessionDetail, SessionStateTag } from "./session"
import { FADE_IN, SetupCard, useSandboxFixes } from "./setup"

const BACKEND_STATUS: Record<SandboxBackend["status"], string> = {
  unavailable: "not installed",
  not_supported: "detected, but running files is not supported yet",
  needs_setup: "needs setup",
  disabled: "turned off by the owner's policy",
  ready: "ready to run files",
}

const ISOLATION: Record<string, string> = {
  shared_kernel: "shared host kernel (not VM-equivalent)",
  hypervisor: "hypervisor-based",
  test_double: "test double",
}

const CHECK_TONE: Record<string, "ok" | "med" | "high" | undefined> = { pass: "ok", unknown: "med", fail: "high" }

export function ChecksTable({ checks, label }: { checks: SandboxCheck[]; label: string }) {
  return (
    <Table aria-label={label}>
      <TableHeader className={headerClass}>
        <TableRow>
          <PlainHead>Check</PlainHead>
          <PlainHead>Result</PlainHead>
          <PlainHead>Detail</PlainHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {checks.map((c) => (
          <TableRow key={c.id} className="text-xs [&>td]:px-2 [&>td]:py-1">
            <TableCell className="font-mono">
              {c.id}
              {c.critical && <span className="ml-1 text-[10px] text-muted-foreground">critical</span>}
            </TableCell>
            <TableCell>
              <Tag tone={CHECK_TONE[c.status]}>{c.status}</Tag>
            </TableCell>
            <TableCell className="break-words text-muted-foreground">{c.detail}</TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

/** Whether files can run right now, the network modes and the limits, all as the server states them. */
export function StatusPanel({ s }: { s: SandboxStatus }) {
  return (
    <div className="grid gap-2">
      {!s.execution.available && <Unavailable title="Sample execution is unavailable" reason={s.execution.reason ?? "The server reports that files cannot run yet."} />}
      <DL
        labelWidth="w-40"
        rows={[
          ["Can run files", s.execution.available ? "yes" : "not yet (see the setup checklist)"],
          ["Network policy", s.network_policy],
          ["Simulated internet", s.simulated_internet ? (s.simulated_internet.available ? "available" : `unavailable: ${s.simulated_internet.reason ?? ""}`) : "not reported"],
          ["Public internet", s.public_internet ? (s.public_internet.available ? "available" : `unavailable: ${s.public_internet.reason ?? ""}`) : "not reported"],
          ["Session duration", `${s.limits.min_duration_s}–${s.limits.max_duration_s} s, then ${s.limits.timeout_behaviors.join(" or ").replace(/_/g, " ")}`],
          ["Sessions", `${s.sessions.active} active${s.sessions.unreconciled.length ? ` · ${s.sessions.unreconciled.length} need reconciliation` : ""}`],
        ]}
      />
      <Limitations items={s.limitations} />
    </div>
  )
}

export function BackendCard({ b }: { b: SandboxBackend }) {
  return (
    <li className="grid gap-1.5 rounded-lg border px-3 py-2.5 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{b.name}</span>
        <Tag tone={b.status === "ready" ? "ok" : b.status === "unavailable" ? undefined : "med"}>{BACKEND_STATUS[b.status]}</Tag>
        {b.version && <span className="font-mono text-muted-foreground">{b.version}</span>}
        {!b.production && <Tag>tests only</Tag>}
      </div>
      <DL
        rows={[
          ["Isolation", ISOLATION[b.isolation_model] ?? b.isolation_model],
          ["Running files", b.execution_enabled ? "ready" : `not now${b.execution_blocker ? `: ${b.execution_blocker}` : ""}`],
          ["Network", b.network_policy],
          ["Telemetry", <CoverageGrid key="c" coverage={b.coverage} />],
        ]}
      />
      {b.checks.length > 0 && <ChecksTable checks={b.checks} label={`${b.name} detection checks`} />}
      <Limitations items={b.limitations} />
    </li>
  )
}

const PAGE = 25

function SessionsPanel({ status, selected, onSelect }: { status: SandboxStatus | null; selected: string | null; onSelect: (id: string | null) => void }) {
  const [state, setState] = useState("")
  const [offset, setOffset] = useState(0)
  const r = useV1Query(`sbxs:${state}:${offset}`, (signal) => listSandboxSessions({ state: state || undefined, limit: PAGE, offset }, { signal }))
  return (
    <div className="grid gap-2">
      <div className="flex items-center gap-2">
        <select
          aria-label="Session state"
          className={nativeSelectClass}
          value={state}
          onChange={(e) => {
            setState(e.target.value)
            setOffset(0)
          }}
        >
          <option value="">All states</option>
          {SESSION_STATES.map((s) => (
            <option key={s} value={s}>
              {s.replace(/_/g, " ")}
            </option>
          ))}
        </select>
        <Button variant="outline" size="sm" aria-label="Reload sessions" onClick={r.reload}>
          <Icon icon={RefreshIcon} className="size-3" />
        </Button>
      </div>
      {r.error && <ErrorNotice error={r.error} onRetry={r.reload} />}
      {r.loading && !r.data && <Loading />}
      {r.data && (
        <>
          {r.data.items.length ? (
            <Table>
              <TableHeader className={headerClass}>
                <TableRow>
                  <PlainHead>Session</PlainHead>
                  <PlainHead>State</PlainHead>
                  <PlainHead>Backend</PlainHead>
                  <PlainHead>Artifact</PlainHead>
                  <PlainHead>Created</PlainHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {r.data.items.map((s) => (
                  <TableRow
                    key={s.id}
                    className={rowClass + " text-xs"}
                    data-state={selected === s.id ? "selected" : undefined}
                    tabIndex={0}
                    aria-selected={selected === s.id}
                    onClick={() => onSelect(s.id)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault()
                        onSelect(s.id)
                      }
                    }}
                  >
                    <TableCell className="font-mono">{s.id}</TableCell>
                    <TableCell>
                      <SessionStateTag state={s.state} />
                    </TableCell>
                    <TableCell>{s.backend_id}</TableCell>
                    <TableCell className="font-mono">{s.artifact_sha256.slice(0, 12)}…</TableCell>
                    <TableCell>{fmtTime(s.created_at)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          ) : (
            <Muted>No runs yet.</Muted>
          )}
          <Pager offset={offset} limit={PAGE} total={r.data.page.total} count={r.data.items.length} onOffset={setOffset} label="sessions" />
        </>
      )}
      {selected && <SessionDetail key={selected} sessionId={selected} status={status} onChanged={r.reload} />}
    </div>
  )
}

/** Short answer to "what is this?" for someone who has never used a sandbox. */
function Explainer({ limitations }: { limitations: readonly string[] }) {
  return (
    <section aria-labelledby="sbx-what" className={`grid gap-1.5 rounded-lg border bg-muted/30 px-3 py-2.5 text-xs ${FADE_IN}`}>
      <h2 id="sbx-what" className="text-sm font-medium">
        What is the sandbox lab?
      </h2>
      <p>
        It runs a file inside a sealed box on this PC and writes down what the file does: the programs it starts and the files it creates, changes or deletes. The box has no network, cannot read your
        documents or saved passwords, and the run stops by itself after the time you pick. Nothing runs until you click, and your original file is never the one that runs.
      </p>
      <details>
        <summary className="cursor-pointer text-muted-foreground">What it cannot do</summary>
        <div className="mt-1">
          <Limitations items={limitations} />
        </div>
      </details>
    </section>
  )
}

export default function SandboxView({ initialArtifactId = null }: { initialArtifactId?: string | null }) {
  const status = useV1Query("sbx-status", (signal) => getSandboxStatus({ signal }))
  const backends = useV1Query("sbx-backends", (signal) => listSandboxBackends({ signal }))
  const [selected, setSelected] = useState<string | null>(null)
  const reloadStatus = status.reload
  const reloadBackends = backends.reload
  const reloadAll = useCallback(() => {
    reloadStatus()
    reloadBackends()
  }, [reloadStatus, reloadBackends])
  const fixes = useSandboxFixes(reloadAll)
  const ready = status.data?.setup?.ready === true
  // the checklist follows the real state: if the engine is started elsewhere, the page notices
  useEffect(() => {
    if (ready) return
    const t = setInterval(() => {
      if (!document.hidden) reloadStatus()
    }, 5000)
    return () => clearInterval(t)
  }, [ready, reloadStatus])
  const missing = status.error?.status === 404 || backends.error?.status === 404
  return (
    <div className="h-full overflow-auto px-6 pt-5 pb-10">
      <PageTitle title="Sandbox lab">Run a file in a sealed box and see what it does. The network is always off, and nothing runs until you click.</PageTitle>
      {missing ? (
        <Unavailable title="The sandbox lab is not available" reason="The sandbox package is not installed in this Sentinel build." />
      ) : (
        <div className="grid max-w-4xl gap-4">
          <Explainer limitations={status.data?.limitations ?? []} />
          {status.error && <ErrorNotice error={status.error} onRetry={status.reload} />}
          {status.loading && !status.data && <Loading />}
          {status.data && <SetupCard status={status.data} onChanged={reloadAll} fixes={fixes} />}
          <RunFlow status={status.data} fixes={fixes} initialArtifactId={initialArtifactId} onStatusChanged={reloadAll} onSession={setSelected} />
          <details className="rounded-lg border px-3 py-2.5 text-xs">
            <summary className="cursor-pointer text-sm font-medium">Advanced: status, backends and earlier runs</summary>
            <div className="mt-3 grid gap-4">
              <section aria-labelledby="sbx-status">
                <h3 id="sbx-status" className="mb-1.5 font-medium">
                  Status
                </h3>
                {status.data && <StatusPanel s={status.data} />}
              </section>
              <section aria-labelledby="sbx-backends">
                <h3 id="sbx-backends" className="mb-1.5 font-medium">
                  Backends
                </h3>
                {backends.error && <ErrorNotice error={backends.error} onRetry={backends.reload} />}
                {backends.loading && !backends.data && <Loading />}
                {backends.data && (
                  <ul className="grid gap-2 xl:grid-cols-2">
                    {backends.data.items.map((b) => (
                      <BackendCard key={b.id} b={b} />
                    ))}
                  </ul>
                )}
              </section>
              <section aria-labelledby="sbx-sessions">
                <h3 id="sbx-sessions" className="mb-1.5 font-medium">
                  Earlier runs
                </h3>
                <SessionsPanel status={status.data} selected={selected} onSelect={setSelected} />
              </section>
            </div>
          </details>
        </div>
      )}
      {fixes.dialog}
    </div>
  )
}
