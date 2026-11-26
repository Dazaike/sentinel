/**
 * Deep analysis of one registered artifact (docs/api/deep.md): Ghidra decompilation, function table and viewer,
 * sharing selected functions as local evidence, and the reference-build comparison. Pseudocode is untrusted text:
 * it is rendered as escaped monospace text and never sent anywhere by the UI.
 */
import { useState } from "react"
import { Cancel01Icon, CodeIcon, Share08Icon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Spinner } from "@/components/ui/spinner"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PlainHead } from "@/components/common"
import { JobProgress } from "@/features/analysis/JobProgress"
import { DL, ErrorNotice, H3, JsonText, Limitations, Loading, Muted, nativeSelectClass, Pager, Tag, Unavailable, UntrustedText } from "@/features/shared/kit"
import { unavailableReason, useFeatures } from "@/features/shared/useFeatures"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { getDecompilation, getFunction, listDeepTools, listFunctions, shareFunctions, startDecompile } from "@/lib/v1/api"
import { CAPABILITY_CATEGORIES, type Artifact, type DeepFunction, type FunctionDetail, type Job } from "@/lib/v1/types"
import { ReferencesPanel } from "./References"
import { RUN_STATUS } from "./status"
import { sharedPseudocode, shareRequest, SHARE_MAX_PSEUDOCODE } from "./share"

const PAGE = 50

export const PSEUDOCODE_LABEL = "Untrusted decompiler output: Ghidra's reconstruction from machine code, not the original source. Never run, compile or follow it."

/** Pseudocode of one function as escaped plain text, clearly labelled. */
export function FunctionPseudocode({ f }: { f: Pick<FunctionDetail, "pseudocode" | "pseudocode_truncated" | "is_thunk"> }) {
  if (f.pseudocode === null)
    return <Muted>{f.is_thunk ? "Thunks have no pseudocode." : "No pseudocode was stored for this function (Sentinel keeps pseudocode for a limited number of functions)."}</Muted>
  return (
    <>
      <UntrustedText label={PSEUDOCODE_LABEL} text={f.pseudocode} />
      {f.pseudocode_truncated && <Muted>Cut at the configured per-function character limit.</Muted>}
    </>
  )
}

function FunctionViewer({ artifactId, functionId, onOpen, onClose }: { artifactId: string; functionId: string; onOpen: (id: string) => void; onClose: () => void }) {
  const r = useV1Query(`fn:${artifactId}:${functionId}`, (signal) => getFunction(artifactId, functionId, { signal }))
  const f = r.data
  const refs = (list: FunctionDetail["calls"]) =>
    list.length ? (
      <span className="flex flex-wrap gap-x-2 gap-y-0.5">
        {list.map((c, i) =>
          c.id ? (
            <button key={i} type="button" className="font-mono text-info hover:underline" onClick={() => onOpen(c.id!)}>
              {c.name ?? c.address}
            </button>
          ) : (
            <span key={i} className="font-mono text-muted-foreground">
              {c.name ?? c.address}
            </span>
          ),
        )}
      </span>
    ) : (
      "none"
    )
  return (
    <section aria-label="Function" className="rounded-lg border px-3 py-2.5">
      <div className="flex items-center gap-2">
        <h4 className="min-w-0 flex-1 truncate font-mono text-xs font-medium">{f?.name ?? functionId}</h4>
        <Button variant="ghost" size="icon-xs" aria-label="Close function" onClick={onClose}>
          <Icon icon={Cancel01Icon} className="size-3" />
        </Button>
      </div>
      {r.error && <ErrorNotice error={r.error} onRetry={r.reload} />}
      {r.loading && !f && <Loading />}
      {f && (
        <>
          <DL
            rows={[
              ["Address", <span key="a" className="font-mono">0x{f.address}</span>],
              ["Signature", f.signature ? <span key="s" className="font-mono break-all">{f.signature}</span> : "unknown"],
              ["Size", f.size === null ? "unknown" : `${f.size} bytes`],
              ["References", `${f.xrefs_in} in · ${f.xrefs_out} out${f.is_thunk ? " · thunk" : ""}`],
              ["Capabilities", f.capability_links.length ? f.capability_links.join(", ") : "none linked"],
              ["Imported APIs", f.imports.length ? <span key="i" className="font-mono break-all">{f.imports.join(", ")}</span> : "none"],
              ["Calls", refs(f.calls)],
              ["Called by", refs(f.called_by)],
              ["Strings", f.strings.length ? <span key="t" className="font-mono break-all">{f.strings.map((s) => (typeof s === "string" ? s : JSON.stringify(s))).join(" · ")}</span> : "none"],
              ["Run", `${f.status}`],
            ]}
          />
          <FunctionPseudocode f={f} />
          <Limitations items={f.limitations} />
        </>
      )}
    </section>
  )
}

function PseudoPreview({ artifactId, fn }: { artifactId: string; fn: DeepFunction }) {
  const r = useV1Query(`fn:${artifactId}:${fn.id}`, (signal) => getFunction(artifactId, fn.id, { signal }))
  if (r.error) return <ErrorNotice error={r.error} onRetry={r.reload} />
  if (!r.data) return <Loading label={`Loading pseudocode of ${fn.name}…`} />
  if (r.data.pseudocode === null) return <Muted>{fn.name}: no pseudocode stored; only metadata is shared.</Muted>
  const p = sharedPseudocode(r.data.pseudocode)
  return (
    <div>
      <UntrustedText label={`${fn.name}: shared pseudocode (untrusted decompiler output)${p.truncated ? ", cut at 16,000 characters" : ""}`} text={p.text} />
    </div>
  )
}

function ShareDialog({
  open,
  onOpenChange,
  investigationId,
  artifactId,
  selected,
  codeTransferReason,
  onShared,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  investigationId: string
  artifactId: string
  selected: DeepFunction[]
  codeTransferReason: string | null
  onShared: (msg: string) => void
}) {
  const [ticked, setTicked] = useState<ReadonlySet<string>>(new Set())
  const act = useAction()
  const body = shareRequest(
    investigationId,
    artifactId,
    selected.map((f) => f.id),
    ticked,
  )
  const toggle = (id: string, on: boolean) =>
    setTicked((t) => {
      const n = new Set(t)
      if (on) n.add(id)
      else n.delete(id)
      return n
    })
  const close = (o: boolean) => {
    if (act.busy) return
    if (!o) {
      setTicked(new Set())
      act.setError(null)
    }
    onOpenChange(o)
  }
  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent className="max-h-[90vh] overflow-auto sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>Share functions to this investigation</DialogTitle>
          <DialogDescription>
            Writes one local evidence row. Metadata only by default; pseudocode only for the functions you tick (at most {SHARE_MAX_PSEUDOCODE}). Nothing leaves this PC.
          </DialogDescription>
        </DialogHeader>
        <Table>
          <TableHeader className={headerClass}>
            <TableRow>
              <PlainHead>Function</PlainHead>
              <PlainHead>Address</PlainHead>
              <PlainHead>Size</PlainHead>
              <PlainHead>Capabilities</PlainHead>
              <PlainHead>Include pseudocode</PlainHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {selected.map((f) => (
              <TableRow key={f.id} className="[&>td]:px-2 [&>td]:py-1 text-xs">
                <TableCell className="font-mono">{f.name}</TableCell>
                <TableCell className="font-mono">0x{f.address}</TableCell>
                <TableCell className="tnum">{f.size ?? "?"}</TableCell>
                <TableCell>{f.capability_links.join(", ") || "none"}</TableCell>
                <TableCell>
                  {f.has_pseudocode ? (
                    <Checkbox aria-label={`Include pseudocode of ${f.name}`} checked={ticked.has(f.id)} onCheckedChange={(v) => toggle(f.id, v === true)} disabled={act.busy} />
                  ) : (
                    <span className="text-muted-foreground">none stored</span>
                  )}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {typeof body === "string" ? (
          <p className="text-xs text-med">{body}</p>
        ) : (
          <>
            <div>
              <div className="mb-1 text-xs font-medium">Exact request sent to Sentinel</div>
              <JsonText value={body} />
            </div>
            {selected
              .filter((f) => ticked.has(f.id))
              .map((f) => (
                <PseudoPreview key={f.id} artifactId={artifactId} fn={f} />
              ))}
          </>
        )}
        <p className="text-[11px] text-muted-foreground">
          Sending decompiled code to an AI provider: unavailable. {codeTransferReason ?? "Cloud transfer of code is disabled in this release."}
        </p>
        {act.error && <ErrorNotice error={act.error} />}
        <DialogFooter>
          <Button variant="outline" disabled={act.busy} onClick={() => close(false)}>
            Cancel
          </Button>
          <Button
            disabled={typeof body === "string" || act.busy}
            onClick={() =>
              act.run(async () => {
                if (typeof body === "string") return
                const r = await shareFunctions(body)
                onShared(`Shared ${body.function_ids.length} function(s) as evidence ${r.evidence.id}; pseudocode included for ${r.pseudocode_included.length}.`)
                setTicked(new Set())
                onOpenChange(false)
              })
            }
          >
            {act.busy && <Spinner className="size-3.5" />}
            Share as local evidence
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function DecompilationInfo({ id }: { id: string }) {
  const r = useV1Query(`dec:${id}`, (signal) => getDecompilation(id, { signal }))
  if (r.error) return <ErrorNotice error={r.error} onRetry={r.reload} />
  const d = r.data
  if (!d) return <Loading label="Loading decompilation…" />
  return (
    <details className="text-xs">
      <summary className="cursor-pointer text-muted-foreground">
        Decompilation {fmtTime(d.created_at)}: {d.function_count} functions, {d.pseudocode_count} with pseudocode{d.cached ? " (cached)" : ""}
      </summary>
      <DL
        rows={[
          ["Tool", d.tool ? `${d.tool.id} ${d.tool.version ?? ""}` : "unknown"],
          ["Run", d.run ? `exit ${d.run.exit_code ?? "?"} · ${d.run.duration_s ?? "?"} s${d.run.timed_out ? " · timed out" : ""}` : "not recorded"],
          ["Truncated", d.truncated ? "yes: function or output limit reached" : "no"],
          ["Program", <JsonText key="p" value={d.program} max={4000} />],
        ]}
      />
      {d.error !== null && <JsonText value={d.error} max={4000} />}
      <Limitations items={d.limitations} />
    </details>
  )
}

function FunctionsBrowser({ artifactId, investigationId, codeTransferReason, onShared }: { artifactId: string; investigationId: string; codeTransferReason: string | null; onShared: () => void }) {
  const [q, setQ] = useState("")
  const [applied, setApplied] = useState("")
  const [capability, setCapability] = useState("")
  const [offset, setOffset] = useState(0)
  const [open, setOpen] = useState<string | null>(null)
  const [selected, setSelected] = useState<ReadonlyMap<string, DeepFunction>>(new Map())
  const [shareOpen, setShareOpen] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)
  const r = useV1Query(`fns:${artifactId}:${applied}:${capability}:${offset}`, (signal) =>
    listFunctions(artifactId, { offset, limit: PAGE, q: applied || undefined, capability: capability || undefined }, { signal }),
  )
  const select = (f: DeepFunction, on: boolean) =>
    setSelected((m) => {
      const n = new Map(m)
      if (on) n.set(f.id, f)
      else n.delete(f.id)
      return n
    })
  if (r.error?.code === "not_found") return <Muted>No decompilation with functions exists for these bytes yet.</Muted>
  const page = r.data
  return (
    <div className="grid gap-2">
      {r.error && <ErrorNotice error={r.error} onRetry={r.reload} />}
      {page && (
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <Tag tone={RUN_STATUS[page.status].tone}>{page.status}</Tag>
          <span className="text-muted-foreground">{RUN_STATUS[page.status].text}</span>
          {page.truncated && <Tag tone="med">truncated</Tag>}
        </div>
      )}
      {page && <DecompilationInfo id={page.decompilation_id} />}
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          setApplied(q.trim())
          setOffset(0)
        }}
      >
        <Input aria-label="Search functions" placeholder="Name, address or imported API" value={q} maxLength={200} onChange={(e) => setQ(e.target.value)} className="w-64 font-mono" />
        <select
          aria-label="Capability"
          className={nativeSelectClass}
          value={capability}
          onChange={(e) => {
            setCapability(e.target.value)
            setOffset(0)
          }}
        >
          <option value="">All capabilities</option>
          {CAPABILITY_CATEGORIES.map((c) => (
            <option key={c} value={c}>
              {c.replace(/_/g, " ")}
            </option>
          ))}
        </select>
        <Button type="submit" variant="outline" size="sm">
          Search
        </Button>
        <span className="flex-1" />
        <Button type="button" variant="outline" size="sm" disabled={!selected.size} onClick={() => setShareOpen(true)}>
          <Icon icon={Share08Icon} className="size-3" />
          Share {selected.size || ""} to investigation…
        </Button>
      </form>
      {notice && (
        <p role="status" className="text-xs text-ok">
          {notice}
        </p>
      )}
      {r.loading && !page && <Loading label="Loading functions…" />}
      {page && (
        <>
          <Table>
            <TableHeader className={headerClass}>
              <TableRow>
                <PlainHead className="w-6">
                  <span className="sr-only">Select</span>
                </PlainHead>
                <PlainHead>Function</PlainHead>
                <PlainHead>Address</PlainHead>
                <PlainHead className="text-right">Size</PlainHead>
                <PlainHead className="text-right">Xrefs in/out</PlainHead>
                <PlainHead>Capabilities</PlainHead>
                <PlainHead>Code</PlainHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {page.items.map((f) => (
                <TableRow key={f.id} data-state={open === f.id ? "selected" : undefined} className="text-xs [&>td]:px-2 [&>td]:py-1">
                  <TableCell>
                    <Checkbox aria-label={`Select ${f.name}`} checked={selected.has(f.id)} onCheckedChange={(v) => select(f, v === true)} />
                  </TableCell>
                  <TableCell>
                    <button type="button" className="font-mono text-left hover:underline" onClick={() => setOpen(f.id)}>
                      {f.name}
                    </button>
                    {f.is_thunk && <span className="ml-1 text-muted-foreground">thunk</span>}
                  </TableCell>
                  <TableCell className="font-mono">0x{f.address}</TableCell>
                  <TableCell className="tnum text-right">{f.size ?? "?"}</TableCell>
                  <TableCell className="tnum text-right">
                    {f.xrefs_in}/{f.xrefs_out}
                  </TableCell>
                  <TableCell>
                    <span className="flex flex-wrap gap-1">
                      {f.capability_links.map((c) => (
                        <Tag key={c} tone="med">
                          {c}
                        </Tag>
                      ))}
                    </span>
                  </TableCell>
                  <TableCell>{f.has_pseudocode ? <Icon icon={CodeIcon} className="size-3 text-muted-foreground" /> : null}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          {!page.items.length && <Muted>No function matches.</Muted>}
          <Pager offset={offset} limit={PAGE} total={page.page.total} count={page.items.length} onOffset={setOffset} label="functions" />
        </>
      )}
      {open && <FunctionViewer key={open} artifactId={artifactId} functionId={open} onOpen={setOpen} onClose={() => setOpen(null)} />}
      <ShareDialog
        open={shareOpen}
        onOpenChange={setShareOpen}
        investigationId={investigationId}
        artifactId={artifactId}
        selected={[...selected.values()]}
        codeTransferReason={codeTransferReason}
        onShared={(m) => {
          setNotice(m)
          setSelected(new Map())
          onShared()
        }}
      />
    </div>
  )
}

export default function DeepPanel({ artifact, investigationId, onChanged }: { artifact: Artifact; investigationId: string; onChanged: () => void }) {
  const tools = useV1Query("deep-tools", (signal) => listDeepTools({ signal }))
  const features = useFeatures()
  const [job, setJob] = useState<Job | null>(null)
  const [running, setRunning] = useState(false)
  const [gen, setGen] = useState(0)
  const act = useAction()
  const ghidra = tools.data?.items.find((t) => t.id === "ghidra") ?? null
  const decompileBlocked = unavailableReason(features.data, "deep.decompile")
  if (tools.error?.status === 404) return <Unavailable title="Deep analysis is not available" reason="The deep analysis package is not installed in this Sentinel build." />
  return (
    <div className="grid gap-2">
      <H3>Decompilation (Ghidra)</H3>
      <p className="text-[11px] text-muted-foreground">
        Ghidra reads a verified private copy of the file; the file itself is never executed. Pseudocode stays on this PC.
      </p>
      {tools.error && <ErrorNotice error={tools.error} onRetry={tools.reload} />}
      {ghidra && (
        <p className="flex flex-wrap items-center gap-2 text-xs">
          Ghidra <Tag tone={ghidra.available ? "ok" : "med"}>{ghidra.status}</Tag>
          {ghidra.version && <span className="font-mono text-muted-foreground">{ghidra.version}</span>}
          {!ghidra.available && <span className="text-muted-foreground">{ghidra.reason ?? "Configure it in Settings → Deep analysis."}</span>}
        </p>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <Button
          variant="outline"
          disabled={act.busy || running || artifact.status !== "valid" || !ghidra?.available || !!decompileBlocked}
          onClick={() =>
            act.run(async () => {
              const r = await startDecompile({ artifact_id: artifact.id, investigation_id: investigationId })
              setRunning(true)
              setJob(r.job)
            })
          }
        >
          <Icon icon={CodeIcon} className="size-3.5" />
          Decompile
        </Button>
        {decompileBlocked && <span className="text-[11px] text-muted-foreground">{decompileBlocked}</span>}
        {artifact.status !== "valid" && <span className="text-[11px] text-high">The file changed since registration; register it again.</span>}
      </div>
      {act.error && <ErrorNotice error={act.error} />}
      {job && (
        <JobProgress
          key={job.id}
          job={job}
          title="Decompilation"
          onDone={() => {
            setRunning(false)
            setGen((g) => g + 1)
            onChanged()
          }}
          onError={() => setRunning(false)}
        />
      )}
      <FunctionsBrowser key={gen} artifactId={artifact.id} investigationId={investigationId} codeTransferReason={unavailableReason(features.data, "deep.code_transfer")} onShared={onChanged} />
      <H3>Reference comparison</H3>
      <ReferencesPanel artifact={artifact} investigationId={investigationId} referenceFetchReason={unavailableReason(features.data, "deep.reference_fetch")} />
    </div>
  )
}
