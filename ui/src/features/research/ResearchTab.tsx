import { useMemo, useState } from "react"
import { FileSearchIcon, LinkSquare02Icon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PlainHead, ToggleLabel } from "@/components/common"
import { ApprovalDialog } from "@/features/analysis/ApprovalDialog"
import { JobProgress, type JobOutcome } from "@/features/analysis/JobProgress"
import { CopyValue, DL, ErrorNotice, JsonText, Loading, Muted, Tag, Unavailable } from "@/features/shared/kit"
import { useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { getIntelSource, getResearch, getSettings, listIntelProviders, startResearch } from "@/lib/v1/api"
import { draftIntelApproval, issueApproval, type UserConfirmation } from "@/lib/v1/approvals"
import { cacheState, extractIndicators, providerSourceHref } from "@/lib/v1/present"
import { asRecord } from "@/features/investigations/evidence"
import type { Evidence, Indicator, Job, Research } from "@/lib/v1/types"

const key = (i: Indicator) => `${i.type}:${i.value}`

const ITEM_TONE: Record<string, "high" | "med" | "ok" | undefined> = { ok: "ok", rate_limited: "med", stale: "med", error: "high", unconfigured: "med" }

function SourceRow({ id }: { id: string }) {
  const [open, setOpen] = useState(false)
  const src = useV1Query(open ? `src:${id}` : null, (signal) => getIntelSource(id, { signal }))
  if (!open)
    return (
      <Button variant="ghost" size="xs" onClick={() => setOpen(true)}>
        Source {id.slice(0, 12)}…
      </Button>
    )
  if (src.loading) return <Loading label="Loading source…" />
  if (src.error) return <ErrorNotice error={src.error} />
  const s = src.data!
  const href = providerSourceHref(s.url)
  return (
    <div className="rounded-md border px-2.5 py-2">
      <DL
        rows={[
          [
            "Page",
            href ? (
              <a key="a" href={href} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-info hover:underline">
                {s.title || s.provider}
                <Icon icon={LinkSquare02Icon} className="size-3" />
              </a>
            ) : (
              <CopyValue key="u" value={s.url ?? "none"} />
            ),
          ],
          ["Provider", s.provider],
          ["Retrieved", fmtTime(s.retrieved_at)],
          ["Published", fmtTime(s.published_at)],
          ["Trust", s.trust_class],
          ["Digest", <CopyValue key="d" value={s.digest ?? ""} />],
        ]}
      />
      {s.excerpt && <p className="mt-1 text-xs break-words whitespace-pre-wrap text-muted-foreground">{s.excerpt}</p>}
    </div>
  )
}

function ResearchResult({ r }: { r: Research }) {
  return (
    <div className="grid gap-2">
      <Table className="table-fixed">
        <TableHeader className={headerClass}>
          <TableRow className="hover:bg-transparent">
            <PlainHead className="w-[34%]">Indicator</PlainHead>
            <PlainHead className="w-24">Provider</PlainHead>
            <PlainHead className="w-24">Result</PlainHead>
            <PlainHead className="w-28">Cache</PlainHead>
            <PlainHead>Summary and sources</PlainHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {r.items.map((it, i) => {
            const cs = cacheState(it)
            return (
              <TableRow key={i} className="align-top [&>td]:px-2 [&>td]:py-1.5">
                <TableCell>
                  <span className="text-[10px] text-muted-foreground uppercase">{it.indicator.type}</span>
                  <CopyValue value={it.indicator.value} className="block" />
                </TableCell>
                <TableCell className="truncate">{it.provider}</TableCell>
                <TableCell>
                  <Tag tone={ITEM_TONE[it.status]}>{it.status.replace("_", " ")}</Tag>
                </TableCell>
                <TableCell className="text-[11px] text-muted-foreground">
                  <Tag tone={cs === "stale" ? "med" : undefined}>{cs}</Tag>
                  <div>{fmtTime(it.fetched_at)}</div>
                </TableCell>
                <TableCell className="whitespace-normal">
                  <JsonText value={it.summary} max={4000} className="max-h-40" />
                  <div className="mt-1 flex flex-col gap-1">
                    {it.source_ids.map((sid) => (
                      <SourceRow key={sid} id={sid} />
                    ))}
                  </div>
                </TableCell>
              </TableRow>
            )
          })}
        </TableBody>
      </Table>
      {r.contradictions.length > 0 && (
        <div className="rounded-lg border border-med/40 px-3 py-2">
          <div className="mb-1 text-xs font-medium">Providers disagree</div>
          <JsonText value={r.contradictions} max={8000} />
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

/**
 * Passive intelligence lookups for indicators found in the evidence. Only hashes, public IPs and host
 * names are offered; the user picks indicators and providers, reviews the exact list, then approves.
 */
export function ResearchTab({ investigationId, evidence, onChanged }: { investigationId: string; evidence: Evidence[]; onChanged: () => void }) {
  const providers = useV1Query("intel-providers", (signal) => listIntelProviders({ signal }))
  const settings = useV1Query("settings", (signal) => getSettings({ signal }))
  const indicators = useMemo(() => extractIndicators(evidence.filter((e) => !e.superseded_by)), [evidence])
  const [picked, setPicked] = useState<Set<string>>(new Set())
  const [chosen, setChosen] = useState<Set<string>>(new Set())
  const [force, setForce] = useState(false)
  const [open, setOpen] = useState(false)
  const [job, setJob] = useState<Job | null>(null)
  const [running, setRunning] = useState(false)
  const [researchId, setResearchId] = useState<string | null>(null)
  const [noResult, setNoResult] = useState(false)
  const result = useV1Query(researchId ? `research:${researchId}` : null, (signal) => getResearch(researchId!, { signal }))

  if (providers.error && (providers.error.status === 404 || providers.error.code === "feature_unavailable"))
    return (
      <Unavailable
        title="Threat intelligence is not available"
        reason={providers.error.code === "feature_unavailable" ? providers.error.message : "The intelligence package is not installed in this Sentinel build."}
      />
    )
  const outbound = settings.data?.items.find((i) => i.key === "network.outbound_enabled")?.value === true
  const usable = (providers.data?.items ?? []).filter((p) => p.enabled && p.configured)
  const selIndicators = indicators.filter((i) => picked.has(key(i)))
  const selProviders = usable.filter((p) => chosen.has(p.id) && selIndicators.some((i) => p.indicator_types.includes(i.type)))
  const toggle = (set: Set<string>, k: string, on: boolean) => {
    const n = new Set(set)
    if (on) n.add(k)
    else n.delete(k)
    return n
  }

  const confirm = async (c: UserConfirmation) => {
    const providerIds = selProviders.map((p) => p.id)
    const a = await issueApproval(draftIntelApproval(investigationId, selIndicators, providerIds), c)
    const r = await startResearch({ investigation_id: investigationId, indicators: selIndicators, providers: providerIds, force_refresh: force, approval_id: a.id })
    setResearchId(null)
    setNoResult(false)
    setRunning(true)
    setJob(r.job)
  }

  const onDone = (o: JobOutcome) => {
    setRunning(false)
    const ref = o.view.resultRefs.find((r) => r.kind === "research" || r.kind === "intel.research")
    const fromResult = asRecord(o.job.result)?.research_id
    const id = ref?.id ?? (typeof fromResult === "string" ? fromResult : null)
    if (id) setResearchId(id)
    else setNoResult(o.view.state === "completed" || o.view.state === "partial")
    onChanged()
  }

  return (
    <div className="grid gap-3">
      {settings.data && !outbound && (
        <Unavailable
          title="Internet lookups are off"
          reason="Turn on “Allow internet requests” in Settings to look indicators up. Sentinel sends nothing until you do, and each lookup still needs your approval."
        />
      )}
      <section aria-label="Indicators">
        <div className="mb-1.5 text-xs font-medium">Indicators found in the evidence</div>
        {indicators.length === 0 ? (
          <Muted>No public indicators (file hashes, public IP addresses, host names) in this investigation yet. Static analysis adds file hashes.</Muted>
        ) : (
          <ul className="grid gap-1">
            {indicators.map((i) => (
              <li key={key(i)}>
                <label className="flex items-center gap-2 text-xs">
                  <Checkbox checked={picked.has(key(i))} onCheckedChange={(v) => setPicked((p) => toggle(p, key(i), v === true))} />
                  <span className="w-14 text-[10px] text-muted-foreground uppercase">{i.type}</span>
                  <span className="font-mono break-all">{i.value}</span>
                </label>
              </li>
            ))}
          </ul>
        )}
        <p className="mt-1 text-[11px] text-muted-foreground">Paths, command lines, user names and private addresses are never offered for lookup.</p>
      </section>
      <section aria-label="Providers">
        <div className="mb-1.5 text-xs font-medium">Providers</div>
        {providers.loading && !providers.data && <Loading />}
        {providers.error && <ErrorNotice error={providers.error} onRetry={providers.reload} />}
        {providers.data && !usable.length && <Muted>No intelligence provider is enabled and configured. Configure one in Settings.</Muted>}
        <ul className="grid gap-1">
          {usable.map((p) => (
            <li key={p.id}>
              <label className="flex flex-wrap items-center gap-2 text-xs">
                <Checkbox checked={chosen.has(p.id)} onCheckedChange={(v) => setChosen((c) => toggle(c, p.id, v === true))} />
                <span>{p.name}</span>
                <span className="text-[11px] text-muted-foreground">{p.indicator_types.join(", ")}</span>
                {p.terms_note && <span className="text-[11px] text-muted-foreground">· {p.terms_note}</span>}
              </label>
            </li>
          ))}
        </ul>
      </section>
      <div className="flex flex-wrap items-center gap-3">
        <ToggleLabel checked={force} onChange={setForce}>
          Ignore cached results
        </ToggleLabel>
        <Button disabled={!outbound || !selIndicators.length || !selProviders.length || running} onClick={() => setOpen(true)}>
          <Icon icon={FileSearchIcon} className="size-3.5" />
          Review lookup…
        </Button>
      </div>
      {job && <JobProgress key={job.id} job={job} title="Intelligence lookup" onDone={onDone} onError={() => setRunning(false)} />}
      {noResult && <Muted>The lookup finished but returned no research record.</Muted>}
      {result.loading && researchId && <Loading label="Loading results…" />}
      {result.error && <ErrorNotice error={result.error} onRetry={result.reload} />}
      {result.data && <ResearchResult r={result.data} />}
      <ApprovalDialog
        open={open}
        onOpenChange={setOpen}
        title="Look up these indicators?"
        description="Sentinel will send exactly these values to the providers listed. Nothing else from this PC is included. The approval is single-use and expires in a few minutes."
        acknowledge="I want these exact values sent to these providers."
        confirmLabel="Approve and look up"
        onConfirm={confirm}
      >
        <DL
          rows={[
            ["Providers", selProviders.map((p) => p.name).join(", ")],
            ["Cached results", force ? "ignored (fresh lookups)" : "reused when still valid"],
          ]}
        />
        <ul aria-label="Values to send" className="max-h-60 overflow-auto rounded-md border bg-panel px-2.5 py-2 font-mono text-[11px]">
          {selIndicators.map((i) => (
            <li key={key(i)} className="break-all">
              {i.type}: {i.value}
            </li>
          ))}
        </ul>
      </ApprovalDialog>
    </div>
  )
}
