import { lazy, Suspense, useState, type ReactNode } from "react"
import { File01Icon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PlainHead } from "@/components/common"
import { JobProgress } from "@/features/analysis/JobProgress"
import { artifactHints } from "@/features/investigations/evidence"
import { CopyValue, DL, ErrorNotice, Field, JsonText, Loading, Muted, nativeSelectClass, Pager, Tag, Unavailable } from "@/features/shared/kit"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/features/shared/layout"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { hasBidiControls, restoreControls, showControls } from "@/lib/jsx/display"
import { getArtifact, getStatic, listCapabilities, listImports, listStrings, registerArtifact, startStatic } from "@/lib/v1/api"
import { CAPABILITY_CATEGORIES, STRING_ENCODINGS, STRING_KINDS, type Artifact, type Evidence, type Job, type StaticResult, type StaticStatus } from "@/lib/v1/types"

const PAGE = 100
const DeepPanel = lazy(() => import("@/features/deep/DeepPanel"))

const STATUS_TEXT: Record<StaticStatus, { tone?: "ok" | "med" | "high"; text: string }> = {
  completed: { tone: "ok", text: "Analysis completed." },
  partial: { tone: "med", text: "Partial: an optional tool or the signature check failed; the rest is shown." },
  malformed: { tone: "med", text: "The file claims to be a PE image but could not be parsed fully; strings, indicators and entropy are still shown." },
  unsupported: { text: "Not a PE32/PE32+ image; only strings, indicators and entropy were extracted." },
  failed: { tone: "high", text: "The analysis failed; nothing below describes the file." },
}

const SIG_TONE: Record<string, "ok" | "med" | "high" | undefined> = { valid: "ok", invalid: "high", unsigned: "med", unverified: "med", error: "med" }

/** A value with the limitations that qualify it, shown right next to it (never collapsed away). */
function Qualified({ children, limitations }: { children: ReactNode; limitations: string[] }) {
  return (
    <div className="grid gap-0.5">
      <div>{children}</div>
      {limitations.map((l, i) => (
        <p key={i} className="text-[10px] text-muted-foreground">
          {l}
        </p>
      ))}
    </div>
  )
}

const text = (v: unknown) => (v === null || v === undefined ? "" : typeof v === "string" ? v : JSON.stringify(v))

/** Static result overview: status, identity, signature/packing/install-time with their limitations, PE facts, indicators as text. */
export function StaticOverview({ r }: { r: StaticResult }) {
  const pe = r.pe
  const s = r.status
  const sig = r.signature
  const pk = r.packing
  const est = r.file_times?.install_time_estimate
  return (
    <div className="grid gap-3">
      <p className="flex flex-wrap items-center gap-2 text-xs">
        <Tag tone={STATUS_TEXT[s].tone}>{s}</Tag>
        {STATUS_TEXT[s].text}
        {r.cached && <span className="text-muted-foreground">(cached result for these exact bytes and settings)</span>}
      </p>
      {r.error && (
        <p className="text-xs text-high">
          <span className="font-mono">{r.error.code}</span>: {r.error.message}
        </p>
      )}
      {r.artifact_status !== "valid" && <p className="text-xs text-high">The file changed or disappeared since it was registered ({r.artifact_status}); this result describes the previously registered bytes.</p>}
      <DL
        rows={[
          ["Format", `${r.format}${pe?.pe_type ? ` (${pe.pe_type})` : ""}`],
          ["Level", r.level],
          ["SHA-256", <CopyValue key="h" value={r.sha256} />],
          ...(r.file ? [["File", `${r.file.size?.toLocaleString("en-US") ?? "?"} bytes · entropy ${r.file.entropy ?? "?"}`] as [string, ReactNode]] : []),
          [
            "Signature",
            sig ? (
              <Qualified key="s" limitations={sig.limitations}>
                <Tag tone={SIG_TONE[sig.status]}>{sig.status}</Tag> {sig.status === "error" ? "unknown (the check failed), not clean" : ""}
                {sig.signature_type && sig.signature_type !== "none" && ` · ${sig.signature_type}`}
                {sig.signer !== null && ` · signer ${text(sig.signer)}`}
                {sig.status_message && <span className="text-muted-foreground"> · {sig.status_message}</span>}
                {sig.observed_at && <span className="text-muted-foreground"> · observed {fmtTime(sig.observed_at)}</span>}
              </Qualified>
            ) : (
              "not checked"
            ),
          ],
          [
            "Packing",
            pk ? (
              <Qualified key="p" limitations={pk.limitations}>
                {pk.suspected === null ? "unknown" : pk.suspected ? `suspected (${pk.confidence ?? "?"} confidence): ${pk.reasons.join("; ")}` : "not suspected"}
              </Qualified>
            ) : (
              "not checked"
            ),
          ],
          ...(est
            ? [
                [
                  "Install time",
                  <Qualified key="i" limitations={est.limitations}>
                    estimate {fmtTime(est.value)} ({est.confidence ?? "?"} confidence{est.basis ? `; ${est.basis}` : ""})
                  </Qualified>,
                ] as [string, ReactNode],
              ]
            : []),
          ...(pe
            ? ([
                ["Machine", [pe.machine, pe.arch].filter(Boolean).join(" · ") || "unknown"],
                ["Subsystem", pe.subsystem ?? "unknown"],
                ["Type", pe.is_dll === null ? "unknown" : pe.is_dll ? "DLL" : "Executable"],
                ["PE timestamp", `${pe.timestamp ?? "none"} (set by the build tools; not a build or install date)`],
                ["Entry", `${text(pe.entry_point)}${pe.entry_section ? ` in ${pe.entry_section}` : ""}`],
                ["Imports / exports", `${pe.import_count ?? "?"} from ${pe.import_dll_count ?? "?"} DLLs / ${pe.export_count ?? "?"}`],
                ["Overlay", pe.overlay_size === null ? "unknown" : `${pe.overlay_size} bytes`],
                ["Resources", pe.resources ? `${pe.resources.count} (${pe.resources.types.join(", ") || "none"})` : "none"],
                ["TLS callbacks", pe.tls?.present ? String(pe.tls.callbacks ?? "present") : "none"],
                [".NET", pe.dotnet ? "yes (managed code; metadata not parsed)" : "no"],
              ] as [string, ReactNode][])
            : []),
          ["Analyzed", fmtTime(r.analyzed_at ?? r.created_at)],
        ]}
      />
      {pe?.resources?.version_info && (
        <div className="text-xs">
          <div className="mb-1 text-[11px] text-muted-foreground">Version information (set by whoever built the file; untrusted)</div>
          <DL rows={Object.entries(pe.resources.version_info).map(([k, v]) => [k, <CopyValue key={k} value={text(v)} />] as [string, ReactNode])} />
        </div>
      )}
      {pe?.resources?.manifest && (
        <p className="text-xs">
          Manifest: <span className="font-mono">{text(pe.resources.manifest.execution_level ?? "?")}</span>
          {pe.resources.manifest.ui_access === true && " · uiAccess"}
          {pe.resources.manifest.auto_elevate === true && " · autoElevate"}
        </p>
      )}
      {pe?.debug?.pdb && (
        <p className="text-xs">
          Debug path (untrusted): <CopyValue value={pe.debug.pdb} />
        </p>
      )}
      {r.indicators.length > 0 && (
        <div className="text-xs">
          <div className="mb-1 text-[11px] text-muted-foreground">
            Network indicators found in the file (text only; Sentinel never contacts them){r.indicators_truncated && " — list truncated"}
          </div>
          <ul className="grid gap-0.5">
            {r.indicators.map((x, i) => (
              <li key={i} className="flex flex-wrap items-center gap-2">
                <span className="w-14 text-[10px] text-muted-foreground uppercase">{x.type}</span>
                <CopyValue value={x.value} />
                {x.scope && <Tag>{x.scope}</Tag>}
                {x.count > 1 && <span className="text-[11px] text-muted-foreground">×{x.count}</span>}
              </li>
            ))}
          </ul>
        </div>
      )}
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
            {pe.sections.map((sec, i) => (
              <TableRow key={i} className="[&>td]:px-2 [&>td]:py-1">
                <TableCell className="truncate font-mono">{sec.name}</TableCell>
                <TableCell className="tnum font-mono">{sec.virtual_size}</TableCell>
                <TableCell className="tnum font-mono">{sec.raw_size}</TableCell>
                <TableCell className={sec.entropy !== null && sec.entropy > 7.2 ? "tnum font-mono text-med" : "tnum font-mono"}>{sec.entropy?.toFixed(2) ?? "?"}</TableCell>
                <TableCell className="truncate text-muted-foreground" title={sec.characteristics.join(", ")}>
                  {sec.characteristics.join(", ")}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {pe && pe.anomalies.length > 0 && (
        <details>
          <summary className="cursor-pointer text-[11px] text-med">Header anomalies ({pe.anomalies.length})</summary>
          <JsonText value={pe.anomalies} max={6000} />
        </details>
      )}
      {r.tools.length > 0 && (
        <div className="grid gap-1 text-xs">
          <div className="text-[11px] text-muted-foreground">Optional tools</div>
          {r.tools.map((t) => (
            <div key={t.id} className="rounded-md border px-2.5 py-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{t.name || t.id}</span>
                {t.version && <span className="font-mono text-muted-foreground">{t.version}</span>}
                <Tag tone={t.status === "ok" ? "ok" : "med"}>{t.status}</Tag>
                {t.reason && <span className="text-muted-foreground">{t.reason}</span>}
                {t.duration_s !== null && <span className="text-muted-foreground">{t.duration_s} s</span>}
              </div>
              {t.findings !== null && <JsonText value={t.findings} max={6000} className="mt-1 max-h-40" />}
              {t.limitations.map((l, i) => (
                <p key={i} className="text-[10px] text-muted-foreground">
                  {l}
                </p>
              ))}
            </div>
          ))}
        </div>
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
  const [encoding, setEncoding] = useState("")
  const [offset, setOffset] = useState(0)
  const r = useV1Query(`strings:${artifactId}:${applied}:${kind}:${encoding}:${offset}`, (signal) =>
    listStrings(artifactId, { offset, limit: PAGE, q: applied || undefined, kind: kind || undefined, encoding: encoding || undefined }, { signal }),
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
        <Input type="search" aria-label="Search strings" placeholder="Search strings (literal text)" value={q} maxLength={200} onChange={(e) => setQ(e.target.value)} className="w-60" />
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
        <select
          aria-label="String encoding"
          className={nativeSelectClass}
          value={encoding}
          onChange={(e) => {
            setOffset(0)
            setEncoding(e.target.value)
          }}
        >
          <option value="">All encodings</option>
          {STRING_ENCODINGS.map((k) => (
            <option key={k} value={k}>
              {k}
            </option>
          ))}
        </select>
        <Button type="submit" variant="outline" size="sm">
          Search
        </Button>
      </form>
      <p className="text-[11px] text-muted-foreground">Strings come from the file and are untrusted. URLs, domains and paths are shown as text and are never opened.</p>
      {r.error && <ErrorNotice error={r.error} onRetry={r.reload} />}
      {r.loading && !r.data && <Loading />}
      {r.data && (
        <>
          <Table className="table-fixed">
            <TableHeader className={headerClass}>
              <TableRow className="hover:bg-transparent">
                <PlainHead className="w-24">Offset</PlainHead>
                <PlainHead className="w-20">Kind</PlainHead>
                <PlainHead className="w-24">Encoding</PlainHead>
                <PlainHead>Value</PlainHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {r.data.items.map((s, i) => (
                <TableRow key={`${s.offset}:${i}`} className="[&>td]:px-2 [&>td]:py-1">
                  <TableCell className="tnum font-mono text-muted-foreground">{s.offset === null ? "recovered" : `0x${s.offset.toString(16)}`}</TableCell>
                  <TableCell>{s.kind}</TableCell>
                  <TableCell className="text-muted-foreground">{s.encoding}</TableCell>
                  <TableCell className="whitespace-normal">
                    <CopyValue value={s.value} />
                    {s.truncated && <span className="text-[10px] text-muted-foreground"> (cut; {s.length ?? "?"} characters in the file)</span>}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          {!r.data.items.length && <Muted>No strings match.</Muted>}
          <Pager offset={offset} limit={PAGE} total={r.data.page.total} count={r.data.items.length} onOffset={setOffset} label="strings" />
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
        <Input type="search" aria-label="Search imports" placeholder="Search DLL or function" value={q} maxLength={200} onChange={(e) => setQ(e.target.value)} className="w-60" />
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
                <PlainHead className="w-24">Loading</PlainHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {r.data.items.map((m, i) => (
                <TableRow key={i} className="[&>td]:px-2 [&>td]:py-1">
                  <TableCell className="truncate font-mono">{m.dll}</TableCell>
                  <TableCell className="truncate font-mono">{m.name ?? (m.ordinal !== null ? `#${m.ordinal}` : "?")}</TableCell>
                  <TableCell className="text-muted-foreground">{m.delay_load ? "delayed" : "at start"}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          {!r.data.items.length && <Muted>No imports match.</Muted>}
          <Pager offset={offset} limit={PAGE} total={r.data.page.total} count={r.data.items.length} onOffset={setOffset} label="imports" />
        </>
      )}
    </div>
  )
}

function Capabilities({ artifactId }: { artifactId: string }) {
  const [category, setCategory] = useState("")
  const [offset, setOffset] = useState(0)
  const r = useV1Query(`caps:${artifactId}:${category}:${offset}`, (signal) => listCapabilities(artifactId, { offset, limit: PAGE, category: category || undefined }, { signal }))
  return (
    <div className="grid gap-2">
      <select
        aria-label="Capability category"
        className={`${nativeSelectClass} w-56`}
        value={category}
        onChange={(e) => {
          setOffset(0)
          setCategory(e.target.value)
        }}
      >
        <option value="">All categories</option>
        {CAPABILITY_CATEGORIES.map((c) => (
          <option key={c} value={c}>
            {c.replace("_", " ")}
          </option>
        ))}
      </select>
      <p className="text-[11px] text-muted-foreground">
        Capabilities describe what the code could do according to static evidence. “Imported” or “referenced” is not proof it was used, and legitimate
        software shows most of them. Confidence is about having the capability, not about intent.
      </p>
      {r.error && <ErrorNotice error={r.error} onRetry={r.reload} />}
      {r.loading && !r.data && <Loading />}
      {r.data?.items.map((c) => (
        <div key={c.id} className="rounded-md border px-2.5 py-2">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="font-medium">{c.name}</span>
            <Tag>{c.category.replace("_", " ")}</Tag>
            <Tag>{c.basis}</Tag>
            <Tag>{c.confidence} confidence</Tag>
            {c.source !== "sentinel.static" && <span className="text-[11px] text-muted-foreground">from {c.source}</span>}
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
      {r.data && !r.data.items.length && <Muted>No capabilities {category ? "in this category" : "identified"}.</Muted>}
      {r.data && <Pager offset={offset} limit={PAGE} total={r.data.page.total} count={r.data.items.length} onOffset={setOffset} label="capabilities" />}
    </div>
  )
}

function ArtifactResults({ artifact, investigationId, onChanged }: { artifact: Artifact; investigationId: string; onChanged: () => void }) {
  const result = useV1Query(`static:${artifact.id}`, (signal) => getStatic(artifact.id, { signal }))
  const [job, setJob] = useState<Job | null>(null)
  const [running, setRunning] = useState(false)
  const [level, setLevel] = useState<"basic" | "advanced">("basic")
  const action = useAction()
  const run = () =>
    action.run(async () => {
      const r = await startStatic({ artifact_id: artifact.id, level, investigation_id: investigationId })
      setRunning(true)
      setJob(r.job)
    })
  const notYet = result.error && result.error.code === "not_found"
  const hasData = result.data && result.data.status !== "failed"
  return (
    <div className="grid gap-3">
      <DL
        rows={[
          ["File", <CopyValue key="p" value={artifact.path || artifact.display_name} />],
          ["SHA-256", <CopyValue key="h" value={artifact.sha256} />],
          ["Size", `${artifact.size.toLocaleString("en-US")} bytes`],
          ["Status", artifact.status === "valid" ? "unchanged since registration" : <span key="s" className="text-high">{artifact.status}: register the file again to analyse its current bytes</span>],
        ]}
      />
      <div className="flex flex-wrap items-end gap-2">
        <Field label="Depth">
          {(id) => (
            <select id={id} className={nativeSelectClass} value={level} onChange={(e) => setLevel(e.target.value as "basic" | "advanced")} disabled={running}>
              <option value="basic">Basic (built-in parser)</option>
              <option value="advanced">Advanced (also configured local tools)</option>
            </select>
          )}
        </Field>
        <Button variant="outline" disabled={action.busy || running || artifact.status !== "valid"} onClick={run}>
          <Icon icon={File01Icon} className="size-3.5" />
          {result.data ? "Analyze again" : "Run static analysis"}
        </Button>
        <span className="text-[11px] text-muted-foreground">Reads the file only; it is never executed or loaded.</span>
      </div>
      {action.error && <ErrorNotice error={action.error} />}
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
            <TabsTrigger value="imports" disabled={!hasData || !result.data.pe}>
              Imports
            </TabsTrigger>
            <TabsTrigger value="strings" disabled={!hasData}>
              Strings
            </TabsTrigger>
            <TabsTrigger value="capabilities" disabled={!hasData}>
              Capabilities{result.data.capability_count !== null && ` (${result.data.capability_count})`}
            </TabsTrigger>
          </TabsList>
          <TabsContent value="overview">
            <StaticOverview r={result.data} />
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
      <section aria-label="Deep analysis" className="border-t pt-2">
        <h3 className="text-sm font-medium">Deep analysis</h3>
        <Suspense fallback={<Loading label="Loading deep analysis…" />}>
          <DeepPanel artifact={artifact} investigationId={investigationId} onChanged={onChanged} />
        </Suspense>
      </section>
    </div>
  )
}

/** Register the target's file as an artifact (hash-pinned identity), then run non-executing local static analysis on it. */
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
          {(id) => <Input id={id} value={showControls(path)} onChange={(e) => setPath(restoreControls(e.target.value))} className="font-mono" placeholder={"C:\\Path\\to\\file.exe"} autoComplete="off" spellCheck={false} />}
        </Field>
        <Button type="submit" variant="outline" disabled={!path.trim() || reg.busy}>
          Register file
        </Button>
      </form>
      {hasBidiControls(path) && (
        <p role="note" className="text-[11px] text-high">
          This path contains text-direction control characters, shown as ⟨U+…⟩ so the real file name is visible. The exact path, including them, is registered.
        </p>
      )}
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
