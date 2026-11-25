import { useState } from "react"
import { File01Icon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PlainHead } from "@/components/common"
import { JobProgress } from "@/features/analysis/JobProgress"
import { artifactHints } from "@/features/investigations/evidence"
import { CopyValue, DL, ErrorNotice, Field, Loading, Muted, nativeSelectClass, Pager, Tag, Unavailable } from "@/features/shared/kit"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/features/shared/layout"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { getArtifact, getStatic, listCapabilities, listImports, listStrings, registerArtifact, startStatic } from "@/lib/v1/api"
import { STRING_KINDS, type Artifact, type Evidence, type Job, type StaticResult } from "@/lib/v1/types"

const PAGE = 100

function Overview({ r }: { r: StaticResult }) {
  const pe = r.pe
  return (
    <div className="grid gap-2">
      <DL
        rows={[
          ["Format", r.format],
          ["Level", r.level],
          ["Status", r.status],
          ["SHA-256", <CopyValue key="h" value={r.sha256} />],
          ["Signature", r.signature ? `${r.signature.status}${r.signature.signer ? " · " + r.signature.signer : ""}` : "not checked"],
          ["Packing", r.packing ? (r.packing.suspected ? `suspected: ${r.packing.reasons.join("; ")}` : "not suspected") : "not checked"],
          ...(pe
            ? ([
                ["Machine", [pe.machine, pe.arch].filter(Boolean).join(" · ") || "unknown"],
                ["Subsystem", pe.subsystem ?? "unknown"],
                ["Type", pe.is_dll === null ? "unknown" : pe.is_dll ? "DLL" : "Executable"],
                ["Imports / exports", `${pe.import_count ?? "?"} / ${pe.export_count ?? "?"}`],
                ["Overlay", pe.overlay_size === null ? "unknown" : `${pe.overlay_size} bytes`],
                ["Resources", pe.resources ? `${pe.resources.count} (${pe.resources.types.join(", ")})` : "none"],
              ] as [string, string][])
            : []),
          ["Analyzed", fmtTime(r.created_at)],
          ["Tools", r.tools.map((t) => `${t.id} ${t.version ?? ""} (${t.status})`).join(", ") || "built-in parser"],
        ]}
      />
      {pe && pe.sections.length > 0 && (
        <Table className="table-fixed">
          <TableHeader className={headerClass}>
            <TableRow className="hover:bg-transparent">
              <PlainHead className="w-28">Section</PlainHead>
              <PlainHead className="w-24">Virtual size</PlainHead>
              <PlainHead className="w-24">Raw size</PlainHead>
              <PlainHead className="w-20">Entropy</PlainHead>
              <PlainHead>Characteristics</PlainHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {pe.sections.map((s, i) => (
              <TableRow key={i} className="[&>td]:px-2 [&>td]:py-1">
                <TableCell className="truncate font-mono">{s.name}</TableCell>
                <TableCell className="tnum font-mono">{s.virtual_size}</TableCell>
                <TableCell className="tnum font-mono">{s.raw_size}</TableCell>
                <TableCell className={s.entropy !== null && s.entropy > 7.2 ? "tnum font-mono text-med" : "tnum font-mono"}>{s.entropy?.toFixed(2) ?? "?"}</TableCell>
                <TableCell className="truncate text-muted-foreground" title={s.characteristics.join(", ")}>
                  {s.characteristics.join(", ")}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {r.limitations.length > 0 && (
        <ul className="list-disc pl-4 text-[11px] text-muted-foreground">
          {r.limitations.map((l, i) => (
            <li key={i}>{l}</li>
          ))}
        </ul>
      )}
    </div>
  )
}

function Strings({ artifactId }: { artifactId: string }) {
  const [q, setQ] = useState("")
  const [applied, setApplied] = useState("")
  const [kind, setKind] = useState("")
  const [offset, setOffset] = useState(0)
  const r = useV1Query(`strings:${artifactId}:${applied}:${kind}:${offset}`, (signal) =>
    listStrings(artifactId, { offset, limit: PAGE, q: applied || undefined, kind: kind || undefined }, { signal }),
  )
  return (
    <div className="grid gap-2">
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          setOffset(0)
          setApplied(q.trim())
        }}
      >
        <Input type="search" aria-label="Search strings" placeholder="Search strings" value={q} onChange={(e) => setQ(e.target.value)} className="w-60" />
        <select
          aria-label="String kind"
          className={nativeSelectClass}
          value={kind}
          onChange={(e) => {
            setOffset(0)
            setKind(e.target.value)
          }}
        >
          <option value="">All kinds</option>
          {STRING_KINDS.map((k) => (
            <option key={k} value={k}>
              {k}
            </option>
          ))}
        </select>
        <Button type="submit" variant="outline" size="sm">
          Search
        </Button>
      </form>
      <p className="text-[11px] text-muted-foreground">Strings come from the file and are untrusted. URLs and paths are shown as text and are never opened.</p>
      {r.error && <ErrorNotice error={r.error} onRetry={r.reload} />}
      {r.loading && !r.data && <Loading />}
      {r.data && (
        <>
          <Table className="table-fixed">
            <TableHeader className={headerClass}>
              <TableRow className="hover:bg-transparent">
                <PlainHead className="w-24">Offset</PlainHead>
                <PlainHead className="w-20">Kind</PlainHead>
                <PlainHead className="w-20">Encoding</PlainHead>
                <PlainHead>Value</PlainHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {r.data.items.map((s, i) => (
                <TableRow key={`${s.offset}:${i}`} className="[&>td]:px-2 [&>td]:py-1">
                  <TableCell className="tnum font-mono text-muted-foreground">0x{s.offset.toString(16)}</TableCell>
                  <TableCell>{s.kind}</TableCell>
                  <TableCell className="text-muted-foreground">{s.encoding}</TableCell>
                  <TableCell className="whitespace-normal">
                    <CopyValue value={s.value} />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          {!r.data.items.length && <Muted>No strings match.</Muted>}
          <Pager offset={offset} limit={PAGE} total={r.data.page?.total} count={r.data.items.length} onOffset={setOffset} label="strings" />
        </>
      )}
    </div>
  )
}

function Imports({ artifactId }: { artifactId: string }) {
  const [q, setQ] = useState("")
  const [applied, setApplied] = useState("")
  const [offset, setOffset] = useState(0)
  const r = useV1Query(`imports:${artifactId}:${applied}:${offset}`, (signal) => listImports(artifactId, { offset, limit: PAGE, q: applied || undefined }, { signal }))
  return (
    <div className="grid gap-2">
      <form
        className="flex items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          setOffset(0)
          setApplied(q.trim())
        }}
      >
        <Input type="search" aria-label="Search imports" placeholder="Search DLL or function" value={q} onChange={(e) => setQ(e.target.value)} className="w-60" />
        <Button type="submit" variant="outline" size="sm">
          Search
        </Button>
      </form>
      {r.error && <ErrorNotice error={r.error} onRetry={r.reload} />}
      {r.loading && !r.data && <Loading />}
      {r.data && (
        <>
          <Table className="table-fixed">
            <TableHeader className={headerClass}>
              <TableRow className="hover:bg-transparent">
                <PlainHead className="w-[40%]">DLL</PlainHead>
                <PlainHead>Function</PlainHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {r.data.items.map((m, i) => (
                <TableRow key={i} className="[&>td]:px-2 [&>td]:py-1">
                  <TableCell className="truncate font-mono">{m.dll}</TableCell>
                  <TableCell className="truncate font-mono">{m.name ?? (m.ordinal !== null && m.ordinal !== undefined ? `#${m.ordinal}` : "?")}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          {!r.data.items.length && <Muted>No imports match.</Muted>}
          <Pager offset={offset} limit={PAGE} total={r.data.page?.total} count={r.data.items.length} onOffset={setOffset} label="imports" />
        </>
      )}
    </div>
  )
}

function Capabilities({ artifactId }: { artifactId: string }) {
  const [q, setQ] = useState("")
  const r = useV1Query(`caps:${artifactId}`, (signal) => listCapabilities(artifactId, { signal }))
  const ql = q.trim().toLowerCase()
  const rows = (r.data?.items ?? []).filter((c) => !ql || `${c.category} ${c.name} ${c.description}`.toLowerCase().includes(ql))
  return (
    <div className="grid gap-2">
      <Input type="search" aria-label="Filter capabilities" placeholder="Filter capabilities" value={q} onChange={(e) => setQ(e.target.value)} className="w-60" />
      <p className="text-[11px] text-muted-foreground">
        Capabilities are inferred from static features. “Imported” or “referenced” means the code could do it, not that it did.
      </p>
      {r.error && <ErrorNotice error={r.error} onRetry={r.reload} />}
      {r.loading && !r.data && <Loading />}
      {rows.map((c) => (
        <div key={c.id} className="rounded-md border px-2.5 py-2">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="font-medium">{c.name}</span>
            <Tag>{c.category}</Tag>
            <Tag>{c.basis}</Tag>
            <Tag>{c.confidence} confidence</Tag>
          </div>
          {c.description && <p className="mt-1 text-xs break-words text-muted-foreground">{c.description}</p>}
          {c.evidence.length > 0 && (
            <ul className="mt-1 grid gap-0.5 text-[11px]">
              {c.evidence.slice(0, 20).map((ev, i) => (
                <li key={i} className="flex gap-2">
                  <span className="text-muted-foreground">{ev.type}</span>
                  <CopyValue value={ev.value} />
                </li>
              ))}
            </ul>
          )}
        </div>
      ))}
      {r.data && !rows.length && <Muted>No capabilities {ql ? "match" : "identified"}.</Muted>}
    </div>
  )
}

function ArtifactResults({ artifact, investigationId, onChanged }: { artifact: Artifact; investigationId: string; onChanged: () => void }) {
  const result = useV1Query(`static:${artifact.id}`, (signal) => getStatic(artifact.id, { signal }))
  const [job, setJob] = useState<Job | null>(null)
  const [running, setRunning] = useState(false)
  const action = useAction()
  const run = () =>
    action.run(async () => {
      const r = await startStatic({ artifact_id: artifact.id, level: "basic", investigation_id: investigationId })
      setRunning(true)
      setJob(r.job)
    })
  const notYet = result.error && result.error.code === "not_found"
  return (
    <div className="grid gap-3">
      <DL
        rows={[
          ["File", <CopyValue key="p" value={artifact.path || artifact.display_name} />],
          ["SHA-256", <CopyValue key="h" value={artifact.sha256} />],
          ["Size", `${artifact.size.toLocaleString("en-US")} bytes`],
          ["Status", artifact.status === "valid" ? "unchanged since registration" : <span key="s" className="text-high">{artifact.status}</span>],
        ]}
      />
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="outline" disabled={action.busy || running} onClick={run}>
          <Icon icon={File01Icon} className="size-3.5" />
          {result.data ? "Analyze again" : "Run static analysis"}
        </Button>
        <span className="text-[11px] text-muted-foreground">Reads the file only; it is never executed.</span>
      </div>
      {action.error &&
        (action.error.status === 404 && action.error.code === "not_found" ? (
          <Unavailable title="Static analysis is not available" reason="The static analysis package is not installed in this Sentinel build." />
        ) : (
          <ErrorNotice error={action.error} />
        ))}
      {job && (
        <JobProgress
          key={job.id}
          job={job}
          title="Static analysis"
          onDone={() => {
            setRunning(false)
            result.reload()
            onChanged()
          }}
          onError={() => setRunning(false)}
        />
      )}
      {result.loading && !result.data && <Loading label="Loading results…" />}
      {result.error && !notYet && <ErrorNotice error={result.error} onRetry={result.reload} />}
      {notYet && !job && <Muted>Not analyzed yet.</Muted>}
      {result.data && (
        <Tabs defaultValue="overview" className="flex flex-col rounded-lg border">
          <TabsList aria-label="Static analysis views">
            <TabsTrigger value="overview">Overview</TabsTrigger>
            <TabsTrigger value="imports">Imports</TabsTrigger>
            <TabsTrigger value="strings">Strings</TabsTrigger>
            <TabsTrigger value="capabilities">Capabilities</TabsTrigger>
          </TabsList>
          <TabsContent value="overview">
            <Overview r={result.data} />
          </TabsContent>
          <TabsContent value="imports">
            <Imports artifactId={artifact.id} />
          </TabsContent>
          <TabsContent value="strings">
            <Strings artifactId={artifact.id} />
          </TabsContent>
          <TabsContent value="capabilities">
            <Capabilities artifactId={artifact.id} />
          </TabsContent>
        </Tabs>
      )}
    </div>
  )
}

/** Register the target's file as an artifact (hash-pinned identity), then run fixed local static analysis on it. */
export function StaticTab({ investigationId, evidence, onChanged }: { investigationId: string; evidence: Evidence[]; onChanged: () => void }) {
  const hints = artifactHints(evidence)
  const [path, setPath] = useState(hints.paths[0] ?? "")
  const [artifactId, setArtifactId] = useState<string | null>(hints.artifactIds[0] ?? null)
  const reg = useAction()
  const artifact = useV1Query(artifactId ? `art:${artifactId}` : null, (signal) => getArtifact(artifactId!, { signal }))
  const register = () =>
    reg.run(async () => {
      const a = await registerArtifact(path.trim())
      setArtifactId(a.id)
    })
  return (
    <div className="grid gap-3">
      <form
        className="flex flex-wrap items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          void register()
        }}
      >
        <Field label="File to analyze" hint="Absolute local path. Sentinel hashes it and re-checks the hash before every use." className="min-w-72 flex-1">
          {(id) => <Input id={id} value={path} onChange={(e) => setPath(e.target.value)} className="font-mono" placeholder={"C:\\Path\\to\\file.exe"} autoComplete="off" spellCheck={false} />}
        </Field>
        <Button type="submit" variant="outline" disabled={!path.trim() || reg.busy}>
          Register file
        </Button>
      </form>
      {hints.paths.length > 1 && (
        <p className="flex flex-wrap gap-2 text-[11px] text-muted-foreground">
          Other paths in this investigation:
          {hints.paths.slice(1).map((p) => (
            <button key={p} type="button" className="font-mono text-info hover:underline" onClick={() => setPath(p)}>
              {p}
            </button>
          ))}
        </p>
      )}
      {reg.error && <ErrorNotice error={reg.error} />}
      {artifact.error &&
        (artifact.error.code === "feature_unavailable" ? (
          <Unavailable title="Static analysis is not available" reason={artifact.error.message} />
        ) : (
          <ErrorNotice error={artifact.error} onRetry={artifact.reload} />
        ))}
      {artifact.data && <ArtifactResults key={artifact.data.id} artifact={artifact.data} investigationId={investigationId} onChanged={onChanged} />}
      {!artifactId && <Muted>No file registered for this investigation yet.</Muted>}
    </div>
  )
}
