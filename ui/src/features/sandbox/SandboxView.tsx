/**
 * Sandbox lab (docs/api/sandbox.md): read-only backend detection, execution status and release blockers, fail-closed
 * preflight for a registered artifact, and sessions. Execution is disabled in this release; this view never claims that
 * any backend contains a sample.
 */
import { useState } from "react"
import { RefreshIcon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PageTitle, PlainHead, rowClass, SectionTitle } from "@/components/common"
import { DL, ErrorNotice, Field, Limitations, Loading, Muted, nativeSelectClass, Pager, Tag, Unavailable } from "@/features/shared/kit"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { createPreflight, createSandboxSession, getSandboxStatus, listSandboxBackends, listSandboxSessions } from "@/lib/v1/api"
import { SESSION_STATES, type Preflight, type SandboxBackend, type SandboxCheck, type SandboxStatus } from "@/lib/v1/types"
import { CoverageGrid, SessionDetail, SessionStateTag } from "./session"

const BACKEND_STATUS: Record<SandboxBackend["status"], string> = {
  unavailable: "not installed",
  detected_unverified: "detected, containment not verified",
  verified: "verified by every code-level gate",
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

/** Execution availability, containment, network modes and release blockers, all as the server states them. */
export function StatusPanel({ s }: { s: SandboxStatus }) {
  return (
    <div className="grid gap-2">
      {!s.execution.available && <Unavailable title="Sample execution is unavailable" reason={s.execution.reason ?? "The server reports execution as unavailable."} />}
      <DL
        labelWidth="w-40"
        rows={[
          ["Containment", s.containment_verified ? "the server reports it verified" : "not verified"],
          ["Network policy", s.network_policy],
          ["Simulated internet", s.simulated_internet ? (s.simulated_internet.available ? "available" : `unavailable: ${s.simulated_internet.reason ?? ""}`) : "not reported"],
          ["Public internet", s.public_internet ? (s.public_internet.available ? "available" : `unavailable: ${s.public_internet.reason ?? ""}`) : "not reported"],
          ["Session duration", `${s.limits.min_duration_s}–${s.limits.max_duration_s} s, then ${s.limits.timeout_behaviors.join(" or ").replace(/_/g, " ")}`],
          ["Sessions", `${s.sessions.active} active${s.sessions.unreconciled.length ? ` · ${s.sessions.unreconciled.length} need reconciliation` : ""}`],
        ]}
      />
      {s.release_blockers.length > 0 && (
        <details open>
          <summary className="cursor-pointer text-xs font-medium">Release blockers ({s.release_blockers.length} open)</summary>
          <ul className="mt-1 grid gap-1 text-xs">
            {s.release_blockers.map((b) => (
              <li key={b.id}>
                <span className="font-mono">{b.id}</span> {b.title}
                {b.detail && <div className="text-muted-foreground">{b.detail}</div>}
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  )
}

export function BackendCard({ b }: { b: SandboxBackend }) {
  return (
    <li className="grid gap-1.5 rounded-lg border px-3 py-2.5 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{b.name}</span>
        <Tag tone={b.status === "unavailable" ? undefined : "med"}>{BACKEND_STATUS[b.status]}</Tag>
        {b.version && <span className="font-mono text-muted-foreground">{b.version}</span>}
        {!b.production && <Tag>tests only</Tag>}
      </div>
      <DL
        rows={[
          ["Isolation", ISOLATION[b.isolation_model] ?? b.isolation_model],
          ["Execution", b.execution_enabled ? "enabled by the server" : `disabled${b.execution_blocker ? `: ${b.execution_blocker}` : ""}`],
          ["Network", b.network_policy],
          ["Telemetry", <CoverageGrid key="c" coverage={b.coverage} />],
        ]}
      />
      {b.checks.length > 0 && <ChecksTable checks={b.checks} label={`${b.name} detection checks`} />}
      <Limitations items={b.limitations} />
    </li>
  )
}

function PreflightPanel({ backends, status, onSession }: { backends: SandboxBackend[]; status: SandboxStatus | null; onSession: (id: string) => void }) {
  const [artifactId, setArtifactId] = useState("")
  const [backendId, setBackendId] = useState("")
  const [pf, setPf] = useState<Preflight | null>(null)
  const [duration, setDuration] = useState("120")
  const [investigationId, setInvestigationId] = useState("")
  const act = useAction()
  const installed = backends.filter((b) => b.installed)
  const backend = backendId || installed[0]?.id || ""
  const min = status?.limits.min_duration_s ?? 10
  const max = status?.limits.max_duration_s ?? 600
  const d = Number(duration)
  const durationOk = Number.isInteger(d) && d >= min && d <= max
  return (
    <div className="grid gap-2">
      <form
        className="flex flex-wrap items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          void act.run(async () => setPf((await createPreflight(backend, artifactId.trim())).preflight))
        }}
      >
        <Field label="Registered artifact id" hint="From the Static tab of an investigation (art_…).">
          {(id) => <Input id={id} value={artifactId} onChange={(e) => setArtifactId(e.target.value)} className="w-72 font-mono" placeholder="art_…" spellCheck={false} />}
        </Field>
        <Field label="Backend">
          {(id) => (
            <select id={id} className={nativeSelectClass} value={backend} onChange={(e) => setBackendId(e.target.value)} disabled={!installed.length}>
              {installed.map((b) => (
                <option key={b.id} value={b.id}>
                  {b.name}
                </option>
              ))}
            </select>
          )}
        </Field>
        <Button type="submit" variant="outline" disabled={!artifactId.trim() || !backend || act.busy}>
          Run preflight
        </Button>
      </form>
      {!installed.length && <Muted>No sandbox backend is installed, so no preflight can run.</Muted>}
      <p className="text-[11px] text-muted-foreground">Preflight only reads state: it re-hashes the file and checks the backend. Every check is critical; anything not passing blocks.</p>
      {act.error && <ErrorNotice error={act.error} />}
      {pf && (
        <section aria-label="Preflight" className="grid gap-2 rounded-lg border px-3 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium">Preflight</span>
            <Tag tone={pf.result === "ready" ? "ok" : "high"}>{pf.result}</Tag>
            <span className="text-muted-foreground">expires {fmtTime(pf.expires_at)}</span>
          </div>
          <ChecksTable checks={pf.checks} label="Preflight checks" />
          {pf.blockers.length > 0 && (
            <ul className="list-disc pl-5 text-muted-foreground">
              {pf.blockers.map((b, i) => (
                <li key={i}>{b}</li>
              ))}
            </ul>
          )}
          <Limitations items={pf.limitations} />
          <form
            className="flex flex-wrap items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              void act.run(async () => {
                const s = await createSandboxSession({
                  preflight_id: pf.id,
                  duration_s: d,
                  network: "off",
                  timeout_behavior: "stop_session",
                  investigation_id: investigationId.trim() || undefined,
                })
                onSession(s.id)
              })
            }}
          >
            <Field label={`Duration (${min}–${max} s)`}>
              {(id) => <Input id={id} inputMode="numeric" value={duration} onChange={(e) => setDuration(e.target.value)} className="w-24 font-mono" />}
            </Field>
            <Field label="Investigation id (optional)">
              {(id) => <Input id={id} value={investigationId} onChange={(e) => setInvestigationId(e.target.value)} className="w-64 font-mono" placeholder="inv_…" spellCheck={false} />}
            </Field>
            <span className="pb-1.5 text-[11px] text-muted-foreground">Network: off (no other mode exists)</span>
            <Button type="submit" variant="outline" disabled={pf.result !== "ready" || !durationOk || act.busy}>
              Create session
            </Button>
          </form>
          {pf.result !== "ready" && <p className="text-[11px] text-med">A blocked preflight cannot back a session.</p>}
        </section>
      )}
    </div>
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
            <Muted>No sessions.</Muted>
          )}
          <Pager offset={offset} limit={PAGE} total={r.data.page.total} count={r.data.items.length} onOffset={setOffset} label="sessions" />
        </>
      )}
      {selected && <SessionDetail key={selected} sessionId={selected} status={status} onChanged={r.reload} />}
    </div>
  )
}

export default function SandboxView() {
  const status = useV1Query("sbx-status", (signal) => getSandboxStatus({ signal }))
  const backends = useV1Query("sbx-backends", (signal) => listSandboxBackends({ signal }))
  const [selected, setSelected] = useState<string | null>(null)
  const missing = status.error?.status === 404 || backends.error?.status === 404
  return (
    <div className="h-full overflow-auto px-6 pt-5 pb-10">
      <PageTitle title="Sandbox lab">
        Read-only sandbox detection and fail-closed preflight checks. Sample execution is disabled in this release; nothing on this page runs a file.
      </PageTitle>
      {missing ? (
        <Unavailable title="The sandbox lab is not available" reason="The sandbox package is not installed in this Sentinel build." />
      ) : (
        <>
          <section aria-labelledby="sbx-status">
            <SectionTitle>
              <span id="sbx-status">Status</span>
            </SectionTitle>
            {status.error && <ErrorNotice error={status.error} onRetry={status.reload} />}
            {status.loading && !status.data && <Loading />}
            {status.data && <StatusPanel s={status.data} />}
          </section>
          <section aria-labelledby="sbx-backends">
            <SectionTitle>
              <span id="sbx-backends">Backends</span>
            </SectionTitle>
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
          <section aria-labelledby="sbx-preflight">
            <SectionTitle>
              <span id="sbx-preflight">Preflight</span>
            </SectionTitle>
            <PreflightPanel backends={backends.data?.items ?? []} status={status.data} onSession={setSelected} />
          </section>
          <section aria-labelledby="sbx-sessions">
            <SectionTitle>
              <span id="sbx-sessions">Sessions</span>
            </SectionTitle>
            <SessionsPanel status={status.data} selected={selected} onSelect={setSelected} />
          </section>
        </>
      )}
    </div>
  )
}
