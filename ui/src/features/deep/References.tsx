/** Reference builds (user-registered, docs/api/deep.md §1.5) and the descriptive artifact-vs-reference comparison (§1.6). */
import { useState, type FormEvent } from "react"
import { Add01Icon, GitCompareIcon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PlainHead } from "@/components/common"
import { JobProgress } from "@/features/analysis/JobProgress"
import { CopyValue, DL, ErrorNotice, Field, H3, JsonText, Limitations, Loading, Muted, nativeSelectClass, Tag, Unavailable } from "@/features/shared/kit"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { listComparisons, listReferences, registerReference, startCompare, type ReferenceInput } from "@/lib/v1/api"
import { REFERENCE_ARCHES, REFERENCE_CHANNELS, type Artifact, type Comparison, type Job, type Reference } from "@/lib/v1/types"
import { RUN_STATUS } from "./status"

export const SIMILARITY_NOTE = "Similarity is not a probability of maliciousness. It only measures how much of the code has a counterpart."

const COMPARABILITY_TEXT: Record<string, string> = {
  high: "high: the builds are comparable",
  medium: "medium: differences limit what the comparison shows",
  low: "low: the builds differ in ways that make most differences expected",
  none: "none: the files cannot be meaningfully compared",
}

const pct = (x: number) => `${(x * 100).toFixed(1)}%`
const pair = (v: unknown) => (Array.isArray(v) && v.length === 2 ? `${String(v[0] ?? "?")} → ${String(v[1] ?? "?")}` : v === null || v === undefined ? "?" : JSON.stringify(v))
const valueText = (v: unknown) => (v === null || v === undefined ? "none" : typeof v === "string" ? v : JSON.stringify(v))

function Counted({ label, a, r, extra }: { label: string; a: number; r: number; extra?: string }) {
  return (
    <span>
      {label}: artifact {a}, reference {r}
      {extra && ` · ${extra}`}
    </span>
  )
}

/** One comparison: comparability and reasons first, metrics with explicit denominators, then security-relevant changes. */
export function ComparisonView({ c, referenceName }: { c: Comparison; referenceName?: string }) {
  const m = c.metrics
  const fn = m.functions
  const meta = m.metadata ? Object.entries(m.metadata).filter(([, v]) => !v.same) : []
  return (
    <article aria-label="Comparison" className="grid gap-2 rounded-lg border px-3 py-2.5 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <Tag tone={RUN_STATUS[c.status].tone}>{c.status}</Tag>
        <span className="font-medium">Comparability {c.comparability ? COMPARABILITY_TEXT[c.comparability] : "unknown (identity changed)"}</span>
        {c.cached && <Tag>cached</Tag>}
        <span className="text-muted-foreground">
          vs {referenceName ?? c.reference_id} · {fmtTime(c.created_at)}
        </span>
      </div>
      {c.reasons.length > 0 && (
        <ul className="list-disc pl-5 text-muted-foreground">
          {c.reasons.map((r, i) => (
            <li key={i}>{r}</li>
          ))}
        </ul>
      )}
      <p className="rounded-md border border-info/40 bg-info/6 px-2.5 py-1.5 text-info">{SIMILARITY_NOTE}</p>

      <H3 className="mt-2">Functions</H3>
      {!fn ? (
        <Muted>Not computed.</Muted>
      ) : fn.status !== "compared" || fn.similarity === null ? (
        <Muted>Function similarity unavailable{fn.reason ? `: ${fn.reason}` : "."}</Muted>
      ) : (
        <DL
          labelWidth="w-36"
          rows={[
            ["With a counterpart", `${fn.matched} of ${fn.denominator} distinct functions (${pct(fn.similarity)})`],
            ["Denominator", fn.denominator_definition || "union of both function sets"],
            ["Totals", `artifact ${fn.artifact_total ?? "?"}, reference ${fn.reference_total ?? "?"}`],
            ["Identical pairs", `${fn.identical ?? "?"} of ${fn.matched} matched`],
            ["Changed pairs", `${fn.changed_count ?? "?"} of ${fn.matched} matched`],
            ["Only in artifact", `${fn.artifact_only ?? "?"} (${fn.new_functions_with_capabilities ?? 0} call capability APIs)`],
            ["Only in reference", `${fn.reference_only ?? "?"}`],
            ["Matching", fn.matching],
          ]}
        />
      )}
      {fn && fn.changed.length > 0 && (
        <details>
          <summary className="cursor-pointer text-muted-foreground">Changed functions ({fn.changed.length})</summary>
          <ul className="mt-1 grid gap-0.5 font-mono">
            {fn.changed.map((x, i) => (
              <li key={i}>
                {x.name ?? x.artifact_id} · size {pair(x.size)}
              </li>
            ))}
          </ul>
        </details>
      )}

      <H3 className="mt-2">Static differences</H3>
      <ul className="grid gap-1">
        {m.hashes && (
          <li>
            SHA-256 {m.hashes.identical ? "identical" : "differs"} · size {m.hashes.artifact_size ?? "?"} vs {m.hashes.reference_size ?? "?"} bytes
          </li>
        )}
        {m.sections && (
          <li>
            <Counted label="Sections" a={m.sections.artifact_count} r={m.sections.reference_count} extra={`added ${m.sections.added.join(", ") || "none"}; removed ${m.sections.removed.join(", ") || "none"}; changed ${m.sections.changed.length}`} />
          </li>
        )}
        {m.imports && (
          <li>
            <Counted label="Imports" a={m.imports.artifact_count} r={m.imports.reference_count} extra={`${m.imports.added_count} added, ${m.imports.removed_count} removed${m.imports.truncated ? " (lists truncated)" : ""}`} />
            {m.imports.added.length > 0 && <div className="font-mono break-all text-muted-foreground">+ {m.imports.added.join(", ")}</div>}
            {m.imports.removed.length > 0 && <div className="font-mono break-all text-muted-foreground">− {m.imports.removed.join(", ")}</div>}
          </li>
        )}
        {m.exports && (
          <li>
            <Counted label="Exports" a={m.exports.artifact_count} r={m.exports.reference_count} extra={`${m.exports.added.length} added, ${m.exports.removed.length} removed`} />
          </li>
        )}
        {m.strings && (
          <li>
            <Counted label="Strings" a={m.strings.artifact_count} r={m.strings.reference_count} extra={`${m.strings.common_count} common, ${m.strings.added_count} added, ${m.strings.removed_count} removed`} />
            {m.strings.new_indicators.length > 0 && (
              <div className="text-muted-foreground">
                New indicators (text, not links):{" "}
                {m.strings.new_indicators.map((x, i) => (
                  <span key={i} className="mr-2 font-mono break-all">
                    {x.type} {x.value}
                  </span>
                ))}
              </div>
            )}
          </li>
        )}
        {m.capabilities && (
          <li>
            <Counted label="Static capabilities" a={m.capabilities.artifact_count} r={m.capabilities.reference_count} />
            {m.capabilities.added.length > 0 && <div className="text-muted-foreground">Added: {m.capabilities.added.map((x) => `${x.category}: ${x.name} (${x.basis})`).join("; ")}</div>}
            {m.capabilities.removed.length > 0 && <div className="text-muted-foreground">Removed: {m.capabilities.removed.map((x) => `${x.category}: ${x.name}`).join("; ")}</div>}
          </li>
        )}
        {m.signature && (
          <li>
            Signature {m.signature.same ? "same" : "differs"}: artifact {m.signature.artifact?.status ?? "unknown"}, reference {m.signature.reference?.status ?? "unknown"}
          </li>
        )}
      </ul>
      {meta.length > 0 && (
        <details>
          <summary className="cursor-pointer text-muted-foreground">Metadata that differs ({meta.length})</summary>
          <DL rows={meta.map(([k, v]) => [k.replace(/_/g, " "), `artifact ${valueText(v.artifact)} · reference ${valueText(v.reference)}`])} labelWidth="w-36" />
        </details>
      )}

      <H3 className="mt-2">Security-relevant changes ({c.security_relevant_changes.length})</H3>
      {c.security_relevant_changes.length === 0 ? (
        <Muted>None found. This is descriptive only; it does not mean the artifact is safe.</Muted>
      ) : (
        <ul className="grid gap-1.5">
          {c.security_relevant_changes.map((s, i) => (
            <li key={i} className="rounded-md border px-2.5 py-1.5">
              <div className="flex flex-wrap items-center gap-1.5">
                <Tag tone="med">{s.kind.replace(/_/g, " ")}</Tag>
                {s.category && <Tag>{s.category}</Tag>}
              </div>
              <div className="mt-0.5">{s.description}</div>
              {s.evidence.length > 0 && <div className="font-mono text-[11px] break-all text-muted-foreground">{s.evidence.map((e) => `${e.type}: ${e.value}`).join(" · ")}</div>}
            </li>
          ))}
        </ul>
      )}
      {c.error !== null && <JsonText value={c.error} max={4000} />}
      <Limitations items={c.limitations} />
    </article>
  )
}

const EMPTY: ReferenceInput = { path: "", vendor: "", product: "", version: "", arch: "x64", channel: "stable", source_note: "" }

function RegisterForm({ onRegistered }: { onRegistered: () => void }) {
  const [f, setF] = useState<ReferenceInput>(EMPTY)
  const act = useAction()
  const set = <K extends keyof ReferenceInput>(k: K, v: ReferenceInput[K]) => setF((x) => ({ ...x, [k]: v }))
  const ok = f.path.trim() && f.vendor.trim() && f.product.trim() && f.version.trim()
  const submit = (e: FormEvent) => {
    e.preventDefault()
    void act.run(async () => {
      const note = f.source_note?.trim()
      await registerReference({ ...f, path: f.path.trim(), vendor: f.vendor.trim(), product: f.product.trim(), version: f.version.trim(), source_note: note || undefined })
      setF(EMPTY)
      onRegistered()
    })
  }
  return (
    <form onSubmit={submit} className="grid gap-2 rounded-lg border px-3 py-2.5">
      <p className="text-[11px] text-muted-foreground">
        A build you obtained yourself (for example from the vendor's installer). Vendor, product, version, architecture and channel are your assertions; Sentinel verifies only the
        file hash and its signature.
      </p>
      <Field label="Local file path">{(id) => <Input id={id} value={f.path} onChange={(e) => set("path", e.target.value)} className="font-mono" placeholder={"C:\\Refs\\app-1.2.3-x64.exe"} spellCheck={false} />}</Field>
      <div className="grid gap-2 sm:grid-cols-3">
        <Field label="Vendor">{(id) => <Input id={id} value={f.vendor} onChange={(e) => set("vendor", e.target.value)} />}</Field>
        <Field label="Product">{(id) => <Input id={id} value={f.product} onChange={(e) => set("product", e.target.value)} />}</Field>
        <Field label="Version">{(id) => <Input id={id} value={f.version} onChange={(e) => set("version", e.target.value)} className="font-mono" />}</Field>
        <Field label="Architecture">
          {(id) => (
            <select id={id} className={nativeSelectClass} value={f.arch} onChange={(e) => set("arch", e.target.value as ReferenceInput["arch"])}>
              {REFERENCE_ARCHES.map((a) => (
                <option key={a}>{a}</option>
              ))}
            </select>
          )}
        </Field>
        <Field label="Channel">
          {(id) => (
            <select id={id} className={nativeSelectClass} value={f.channel} onChange={(e) => set("channel", e.target.value as ReferenceInput["channel"])}>
              {REFERENCE_CHANNELS.map((a) => (
                <option key={a}>{a}</option>
              ))}
            </select>
          )}
        </Field>
      </div>
      <Field label="Where it came from (optional)">{(id) => <Input id={id} value={f.source_note ?? ""} onChange={(e) => set("source_note", e.target.value)} />}</Field>
      {act.error && <ErrorNotice error={act.error} />}
      <div>
        <Button type="submit" variant="outline" size="sm" disabled={!ok || act.busy}>
          Register reference
        </Button>
      </div>
    </form>
  )
}

function ReferenceRow({ r, artifact, busy, onCompare }: { r: Reference; artifact: Artifact; busy: boolean; onCompare: (r: Reference) => void }) {
  const p = r.provenance
  return (
    <TableRow className="text-xs [&>td]:px-2 [&>td]:py-1">
      <TableCell>
        <div className="font-medium">{r.display_name || r.id}</div>
        <CopyValue value={r.sha256} className="text-[10px] text-muted-foreground" />
      </TableCell>
      <TableCell>
        {p.vendor} · {p.product} {p.version}
        <div className="text-[10px] text-muted-foreground">
          {p.arch} · {p.channel} · {p.asserted_by === "user" ? "user-asserted" : p.asserted_by} · {p.retrieval}
        </div>
      </TableCell>
      <TableCell>{r.signature ? `${r.signature.status}${r.signature.signer ? ` · ${r.signature.signer}` : ""}` : "not observed"}</TableCell>
      <TableCell>{r.artifact_status === "valid" ? "unchanged" : <span className="text-high">{r.artifact_status}</span>}</TableCell>
      <TableCell>
        <Button variant="outline" size="sm" disabled={busy || r.artifact_status !== "valid" || artifact.status !== "valid"} onClick={() => onCompare(r)}>
          <Icon icon={GitCompareIcon} className="size-3" />
          Compare
        </Button>
      </TableCell>
    </TableRow>
  )
}

export function ReferencesPanel({ artifact, investigationId, referenceFetchReason }: { artifact: Artifact; investigationId: string; referenceFetchReason: string | null }) {
  const refs = useV1Query("references", (signal) => listReferences({ signal }))
  const [gen, setGen] = useState(0)
  const cmps = useV1Query(`cmps:${artifact.id}:${gen}`, (signal) => listComparisons({ artifact_id: artifact.id, limit: 50 }, { signal }))
  const [adding, setAdding] = useState(false)
  const [job, setJob] = useState<Job | null>(null)
  const [running, setRunning] = useState(false)
  const [open, setOpen] = useState<string | null>(null)
  const act = useAction()
  const refName = (id: string) => refs.data?.items.find((r) => r.id === id)?.display_name
  const compare = (r: Reference) =>
    act.run(async () => {
      const res = await startCompare({ artifact_id: artifact.id, reference_id: r.id, investigation_id: investigationId })
      setRunning(true)
      setJob(res.job)
    })
  const shown = cmps.data?.items.find((c) => c.id === open) ?? null
  return (
    <div className="grid gap-2">
      <Unavailable title="Official-source retrieval is unavailable" reason={referenceFetchReason ?? "Sentinel does not download reference builds. Register a build you obtained yourself."} />
      {refs.error && <ErrorNotice error={refs.error} onRetry={refs.reload} />}
      <div className="flex items-center gap-2">
        <Button variant="outline" size="sm" onClick={() => setAdding((v) => !v)} aria-expanded={adding}>
          <Icon icon={Add01Icon} className="size-3" />
          Register a reference build
        </Button>
      </div>
      {adding && (
        <RegisterForm
          onRegistered={() => {
            setAdding(false)
            refs.reload()
          }}
        />
      )}
      {refs.loading && !refs.data && <Loading label="Loading references…" />}
      {refs.data && (
        <>
          {refs.data.items.length ? (
            <Table>
              <TableHeader className={headerClass}>
                <TableRow>
                  <PlainHead>Reference</PlainHead>
                  <PlainHead>Provenance</PlainHead>
                  <PlainHead>Signature</PlainHead>
                  <PlainHead>File</PlainHead>
                  <PlainHead>
                    <span className="sr-only">Actions</span>
                  </PlainHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {refs.data.items.map((r) => (
                  <ReferenceRow key={r.id} r={r} artifact={artifact} busy={act.busy || running} onCompare={compare} />
                ))}
              </TableBody>
            </Table>
          ) : (
            <Muted>No reference builds registered.</Muted>
          )}
        </>
      )}
      <p className="text-[11px] text-muted-foreground">Both files need a completed static analysis of their current bytes; function similarity also needs a decompilation of each.</p>
      {act.error && <ErrorNotice error={act.error} />}
      {job && (
        <JobProgress
          key={job.id}
          job={job}
          title="Comparison"
          onDone={() => {
            setRunning(false)
            setGen((g) => g + 1)
          }}
          onError={() => setRunning(false)}
        />
      )}
      {cmps.error && <ErrorNotice error={cmps.error} onRetry={cmps.reload} />}
      {cmps.data && cmps.data.items.length > 0 && (
        <ul className="grid gap-1 text-xs" aria-label="Comparisons of this file">
          {cmps.data.items.map((c) => (
            <li key={c.id}>
              <button type="button" aria-expanded={open === c.id} className="flex w-full flex-wrap items-center gap-2 rounded-md px-2 py-1 text-left hover:bg-muted/60" onClick={() => setOpen(open === c.id ? null : c.id)}>
                <Tag tone={RUN_STATUS[c.status].tone}>{c.status}</Tag>
                <span>vs {refName(c.reference_id) ?? c.reference_id}</span>
                <span className="text-muted-foreground">comparability {c.comparability ?? "unknown"}</span>
                <span className="ml-auto text-muted-foreground">{fmtTime(c.created_at)}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {shown && <ComparisonView c={shown} referenceName={refName(shown.reference_id)} />}
    </div>
  )
}
