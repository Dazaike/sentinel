import { useMemo, useState } from "react"
import { FileSearchIcon, LinkSquare02Icon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Spinner } from "@/components/ui/spinner"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PlainHead, ToggleLabel } from "@/components/common"
import { ApprovalDialog } from "@/features/analysis/ApprovalDialog"
import { JobProgress } from "@/features/analysis/JobProgress"
import { contradictionText } from "@/features/investigations/evidence"
import { CopyValue, DL, ErrorNotice, JsonText, Loading, Muted, Tag, Unavailable } from "@/features/shared/kit"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { getIntelSource, getResearch, getSettings, listIntelProviders, startResearch, type ResearchRequest } from "@/lib/v1/api"
import { intelApprovalDraft, issueApproval, type UserConfirmation } from "@/lib/v1/approvals"
import { V1Error } from "@/lib/v1/errors"
import { cacheState, extractIndicators, providerSourceHref } from "@/lib/v1/present"
import { intelApprovalNeeded, intelPreview, type Evidence, type Indicator, type IntelApprovalNeeded, type Job, type Research } from "@/lib/v1/types"
import { InvalidResponseError, parse } from "@/lib/v1/validate"

const key = (i: Indicator) => `${i.type}:${i.value}`

const ITEM_TONE: Record<string, "high" | "med" | "ok" | undefined> = { ok: "ok", rate_limited: "med", stale: "med", error: "high", unconfigured: "med", unsupported: "med" }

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
            ) : s.url ? (
              <CopyValue key="u" value={s.url} />
            ) : (
              "none (local source)"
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
      {s.limitations.map((l, i) => (
        <p key={i} className="text-[10px] text-muted-foreground">
          {l}
        </p>
      ))}
    </div>
  )
}

function ResearchResult({ r }: { r: Research }) {
  return (
    <div className="grid gap-2">
      <div className="flex items-center gap-2 text-xs">
        Research <Tag tone={r.status === "completed" ? "ok" : "med"}>{r.status}</Tag>
        {r.error && <span className="text-high">{r.error.message || r.error.code}</span>}
      </div>
      <Table className="table-fixed">
        <TableHeader className={headerClass}>
          <TableRow className="hover:bg-transparent">
            <PlainHead className="w-[30%]">Indicator</PlainHead>
            <PlainHead className="w-24">Provider</PlainHead>
            <PlainHead className="w-28">Result</PlainHead>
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
                  <span className="text-[10px] text-muted-foreground uppercase">
                    {it.indicator.type}
                    {it.indicator.derived_from && ` (from ${it.indicator.derived_from})`}
                  </span>
                  <CopyValue value={it.indicator.value} className="block" />
                </TableCell>
                <TableCell className="truncate">{it.provider}</TableCell>
                <TableCell className="whitespace-normal">
                  <Tag tone={ITEM_TONE[it.status]}>{it.status.replace("_", " ")}</Tag>
                  {it.assessment && (
                    <div className="mt-1">
                      <Tag tone={it.assessment === "flagged" ? "high" : undefined}>{it.assessment.replace("_", " ")}</Tag>
                    </div>
                  )}
                  {it.error && (
                    <div className="mt-1 text-[11px] break-words text-med">
                      <span className="font-mono">{it.error.code}</span> {it.error.message}
                    </div>
                  )}
                  {it.retry_after_s !== null && <div className="text-[11px] text-muted-foreground">retry after {Math.round(it.retry_after_s)} s</div>}
                </TableCell>
                <TableCell className="text-[11px] whitespace-normal text-muted-foreground">
                  <Tag tone={cs === "stale" ? "med" : undefined}>{cs}</Tag>
                  {it.cached_status && <div>cached answer: {it.cached_status}</div>}
                  {it.cache_fallback && <div className="text-med">refresh failed; showing the cached answer</div>}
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
          <div className="mb-1 text-xs font-medium">Providers disagree (both claims kept, neither verified)</div>
          <ul className="grid gap-1 text-xs">
            {r.contradictions.map((c, i) => (
              <li key={i} className="break-words">
                {contradictionText(c)}
              </li>
            ))}
          </ul>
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

/** The server's exact request preview from `approval_required` details (docs/api/intel.md §3). */
export function IntelPreviewView({ need }: { need: IntelApprovalNeeded }) {
  let p = null
  try {
    p = parse(intelPreview, need.preview, "$.details.preview")
  } catch (e) {
    if (!(e instanceof InvalidResponseError)) throw e
  }
  return (
    <div className="grid gap-2 text-xs">
      {p ? (
        <>
          {p.summary && <p className="font-medium">{p.summary}</p>}
          {p.requests.length > 0 && (
            <ol aria-label="Requests that will be sent" className="grid gap-1.5 rounded-md border bg-panel px-2.5 py-2 font-mono text-[11px]">
              {p.requests.map((r, i) => (
                <li key={i} className="grid gap-0.5 break-all">
                  <span>
                    {r.method} {r.url}
                  </span>
                  <span className="text-muted-foreground">
                    to {r.provider_name ?? r.provider} ({r.host}) · sends {JSON.stringify(r.sends)}
                  </span>
                  {r.headers.map((h, j) => (
                    <span key={j} className="text-muted-foreground">
                      {h}
                    </span>
                  ))}
                </li>
              ))}
            </ol>
          )}
          {p.local_lookups.length > 0 && <p className="text-muted-foreground">Local only (no network): {p.local_lookups.map((l) => l.provider).join(", ")}</p>}
          {p.not_sent.length > 0 && (
            <ul className="text-muted-foreground">
              {p.not_sent.map((n, i) => (
                <li key={i}>
                  Not sent to {n.provider}: {n.reason}
                </li>
              ))}
            </ul>
          )}
          {p.never_sent.length > 0 && <p className="text-muted-foreground">Never sent: {p.never_sent.join("; ")}.</p>}
          {p.redirects && <p className="text-muted-foreground">Redirects: {p.redirects}.</p>}
          {p.limitations.length > 0 && <p className="text-muted-foreground">{p.limitations.join(" ")}</p>}
        </>
      ) : (
        <p className="text-high">The server's preview has an unexpected shape; the raw preview is shown below.</p>
      )}
      <details open={!p}>
        <summary className="cursor-pointer text-[11px] text-muted-foreground">Raw preview and approval request</summary>
        <JsonText value={need} className="mt-1" />
      </details>
    </div>
  )
}

/**
 * Passive intelligence lookups for indicators found in the evidence. Only hashes, public IPs and host names are
 * offered. "Review lookup" asks the server what would be sent (403 `approval_required` with the exact preview,
 * no network calls); only after the user confirms is the approval issued with the server's target/params verbatim.
 * Lookups that need no network (local/cached-only) start directly.
 */
export function ResearchTab({ investigationId, evidence, onChanged }: { investigationId: string; evidence: Evidence[]; onChanged: () => void }) {
  const providers = useV1Query("intel-providers", (signal) => listIntelProviders({ signal }))
  const settings = useV1Query("settings", (signal) => getSettings({ signal }))
  const found = useMemo(() => extractIndicators(evidence.filter((e) => !e.superseded_by)), [evidence])
  const [queries, setQueries] = useState<string[]>([])
  const [draft, setDraft] = useState("")
  const indicators = useMemo<Indicator[]>(() => [...found, ...queries.map((value) => ({ type: "text" as const, value }))], [found, queries])
  const [picked, setPicked] = useState<Set<string>>(new Set())
  const [chosen, setChosen] = useState<Set<string>>(new Set())
  const [force, setForce] = useState(false)
  const [need, setNeed] = useState<{ need: IntelApprovalNeeded; body: ResearchRequest } | null>(null)
  const [job, setJob] = useState<Job | null>(null)
  const [running, setRunning] = useState(false)
  const [researchId, setResearchId] = useState<string | null>(null)
  const review = useAction()
  const result = useV1Query(researchId ? `research:${researchId}` : null, (signal) => getResearch(researchId!, { signal }))

  if (providers.error && (providers.error.status === 404 || providers.error.code === "feature_unavailable"))
    return (
      <Unavailable
        title="Threat intelligence is not available"
        reason={providers.error.code === "feature_unavailable" ? providers.error.message : "The intelligence package is not installed in this Sentinel build."}
      />
    )
  const outbound = settings.data?.items.find((i) => i.key === "network.outbound_enabled")?.value === true
  const usable = (providers.data?.items ?? []).filter((p) => p.enabled && p.configured && p.available && p.locality !== "none")
  const selIndicators = indicators.filter((i) => picked.has(key(i)))
  const selProviders = usable.filter((p) => chosen.has(p.id) && selIndicators.some((i) => p.indicator_types.includes(i.type)))
  const toggle = (set: Set<string>, k: string, on: boolean) => {
    const n = new Set(set)
    if (on) n.add(k)
    else n.delete(k)
    return n
  }

  // The research id comes with the 202 answer; its record is reloaded when the job ends.
  const begin = (r: { job: Job; research_id: string }) => {
    setRunning(true)
    setJob(r.job)
    setResearchId(r.research_id)
  }

  const startReview = () =>
    review.run(async () => {
      const body: ResearchRequest = { investigation_id: investigationId, indicators: selIndicators, providers: selProviders.map((p) => p.id), force_refresh: force }
      try {
        // No approval_id: remote lookups answer 403 approval_required with the exact preview and send nothing.
        const r = await startResearch(body)
        begin(r)
      } catch (e) {
        if (!(e instanceof V1Error) || e.code !== "approval_required") throw e
        setNeed({ need: parse(intelApprovalNeeded, e.details ?? {}, "$.error.details"), body })
      }
    })

  const confirm = async (c: UserConfirmation) => {
    if (!need) throw new V1Error("approval_boundary", "Review the lookup again.")
    const approval = await issueApproval(intelApprovalDraft(need.need), c)
    const r = await startResearch({ ...need.body, approval_id: approval.id })
    begin(r)
  }

  const onDone = () => {
    setRunning(false)
    result.reload()
    onChanged()
  }

  const addQuery = () => {
    const value = draft.trim().split(/\s+/).join(" ")
    if (!value) return
    setQueries((q) => (q.includes(value) ? q : [...q, value]))
    setPicked((p) => new Set(p).add(key({ type: "text", value })))
    setDraft("")
  }

  return (
    <div className="grid gap-3">
      {settings.data && !outbound && (
        <Unavailable
          title="Internet lookups are off"
          reason="Remote providers are refused while “Allow internet requests” is off in Settings. Local sources (the last Autoruns VirusTotal column) still work. Each remote lookup also needs your approval."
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
        <form
          className="mt-2 flex flex-wrap items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault()
            addQuery()
          }}
        >
          <Input aria-label="Web search text" className="w-72" maxLength={200} autoComplete="off" spellCheck={false} placeholder="Product or file name, e.g. serein.exe" value={draft} onChange={(e) => setDraft(e.target.value)} />
          <Button type="submit" variant="outline" size="sm" disabled={!draft.trim()}>
            Add web search
          </Button>
        </form>
        <p className="mt-1 text-[11px] text-muted-foreground">
          Web search sends only this text (never paths or evidence) to the “Web search (Gemini)” provider, which must be enabled in Settings, and needs your approval. The answer is a model summary of web pages, not a verdict.
        </p>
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
                <Tag tone={p.locality === "local" ? "ok" : "med"}>{p.locality === "local" ? "local" : p.endpoint_host ?? "remote"}</Tag>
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
        <Button disabled={!selIndicators.length || !selProviders.length || running || review.busy} onClick={startReview}>
          {review.busy ? <Spinner className="size-3.5" /> : <Icon icon={FileSearchIcon} className="size-3.5" />}
          Review lookup…
        </Button>
      </div>
      {review.error && <ErrorNotice error={review.error} />}
      {job && <JobProgress key={job.id} job={job} title="Intelligence lookup" onDone={onDone} onError={() => setRunning(false)} />}
      {result.loading && researchId && !result.data && <Loading label="Loading results…" />}
      {result.error && <ErrorNotice error={result.error} onRetry={result.reload} />}
      {result.data && <ResearchResult r={result.data} />}
      {need && (
        <ApprovalDialog
          open
          onOpenChange={(o) => !o && setNeed(null)}
          title="Look up these indicators?"
          description="This is the server's exact plan: these requests go to these hosts and nothing else from this PC is included. The approval is single-use and expires in a few minutes."
          acknowledge="Send exactly these requests."
          confirmLabel="Approve and look up"
          onConfirm={async (c) => {
            await confirm(c)
            setNeed(null)
          }}
        >
          <IntelPreviewView need={need.need} />
        </ApprovalDialog>
      )}
    </div>
  )
}
