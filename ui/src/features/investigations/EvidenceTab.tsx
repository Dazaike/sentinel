import { useEffect, useMemo, useRef, useState, type ReactNode } from "react"
import { LinkSquare02Icon } from "@hugeicons/core-free-icons"
import { Icon, ToggleLabel } from "@/components/common"
import { SevBadge } from "@/components/sev"
import { Input } from "@/components/ui/input"
import { CopyValue, DL, ErrorNotice, H3, JsonText, Loading, Muted, nativeSelectClass, Tag } from "@/features/shared/kit"
import { useV1Query } from "@/features/shared/useV1"
import { VerdictView, type Recommendation } from "@/features/analysis/views"
import { fmtTime } from "@/lib/format"
import { getAnalysis } from "@/lib/v1/api"
import { cacheState, providerSourceHref, TRUST_HINT, TRUST_LABEL, VERDICT_LABEL } from "@/lib/v1/present"
import { analysisResult, TRUST_CLASSES, type Evidence, type TrustClass, type Verdict } from "@/lib/v1/types"
import { cn } from "@/lib/utils"
import { aiInterpretation, asRecord, collectContradictions, intelEvidence, scalarText as s } from "./evidence"

const TRUST_TONE: Record<TrustClass, "ok" | "info" | "med" | undefined> = {
  machine_observation: "ok",
  external_claim: "info",
  model_interpretation: "med",
  user_assertion: undefined,
}

function TrustTag({ t }: { t: TrustClass }) {
  return (
    <span title={TRUST_HINT[t]}>
      <Tag tone={TRUST_TONE[t]}>{TRUST_LABEL[t]}</Tag>
    </span>
  )
}

/** One DL row for an untrusted scalar: copyable text, or an explicit "not collected". */
function valueRow(k: string, v: unknown): [string, ReactNode] {
  const t = s(v)
  return [k, t === null || t === "" ? <span className="text-muted-foreground">not collected</span> : <CopyValue value={t} />]
}

function RecordView({ kind, data }: { kind: string; data: Record<string, unknown> }) {
  const rec = asRecord(data.record) ?? {}
  const rule = asRecord(data.rule)
  const flags = Array.isArray(rule?.flags) ? (rule.flags as unknown[]) : []
  let rows: [string, ReactNode][]
  if (kind === "observation.process") {
    const sig = asRecord(rec.sig)
    rows = [
      valueRow("Name", rec.name),
      valueRow("PID", rec.pid),
      valueRow("Parent PID", rec.ppid),
      valueRow("Path", rec.path),
      valueRow("Command", rec.cmd),
      valueRow("Started", rec.start),
      valueRow("Signature", sig ? [s(sig.status), s(sig.signer)].filter(Boolean).join(" · ") : null),
    ]
  } else if (kind === "observation.connection") {
    rows = [
      valueRow("Protocol", rec.proto),
      valueRow("Local", rec.la !== undefined ? `${s(rec.la)}:${s(rec.lp)}` : null),
      valueRow("Remote", rec.ra ? `${s(rec.ra)}:${s(rec.rp)}` : null),
      valueRow("Host", rec.host),
      valueRow("State", rec.st),
      valueRow("PID", rec.pid),
    ]
  } else
    rows = Object.entries(rec)
      .slice(0, 30)
      .map(([k, v]) => valueRow(k, typeof v === "object" && v !== null ? JSON.stringify(v) : v))
  const missing = Array.isArray(data.missing_fields) ? (data.missing_fields as unknown[]).filter((x): x is string => typeof x === "string") : []
  return (
    <>
      <DL rows={rows} />
      {flags.length > 0 && (
        <div className="my-2 flex flex-col gap-1">
          {flags.map((f, i) => {
            const pair = Array.isArray(f) ? f : []
            const sev = (["high", "med", "low", "info"] as const).find((x) => x === pair[0]) ?? "info"
            return (
              <div key={i} className="flex items-start gap-2 text-xs">
                <SevBadge sev={sev} />
                <span className="break-words">{s(pair[1]) ?? ""}</span>
              </div>
            )
          })}
        </div>
      )}
      {missing.length > 0 && <p className="text-[11px] text-med">Not available at collection time: {missing.join(", ")}</p>}
    </>
  )
}

/** Source citations: provider pages may be links (https only, no referrer); everything else is text. */
function Citations({ data }: { data: Record<string, unknown> }) {
  const sources = Array.isArray(data.sources) ? data.sources.map(asRecord).filter((x): x is Record<string, unknown> => x !== null) : []
  const ids = Array.isArray(data.source_ids) ? data.source_ids.filter((x): x is string => typeof x === "string") : []
  if (!sources.length && !ids.length) return null
  return (
    <div className="my-2">
      <div className="mb-1 text-[11px] text-muted-foreground">Sources</div>
      <ul className="grid gap-1 text-xs">
        {sources.map((src, i) => {
          const url = s(src.url)
          const href = providerSourceHref(url)
          const title = s(src.title) || s(src.provider) || "source"
          return (
            <li key={i} className="flex flex-wrap items-center gap-2">
              {href ? (
                <a href={href} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-info hover:underline">
                  {title}
                  <Icon icon={LinkSquare02Icon} className="size-3" />
                </a>
              ) : (
                <span>{title}</span>
              )}
              {url && !href && <CopyValue value={url} className="text-muted-foreground" />}
              {s(src.retrieved_at) && <span className="text-muted-foreground">retrieved {fmtTime(s(src.retrieved_at))}</span>}
            </li>
          )
        })}
        {ids.map((id) => (
          <li key={id}>
            <CopyValue value={id} />
          </li>
        ))}
      </ul>
    </div>
  )
}

/** Per-provider results of an `intel.reputation` row, with cache freshness (unknown is not clean). */
function IntelResults({ results }: { results: unknown[] }) {
  const rows = results.map(asRecord).filter((x): x is Record<string, unknown> => x !== null)
  if (!rows.length) return null
  return (
    <ul className="my-2 grid gap-1 text-xs">
      {rows.map((r, i) => {
        const st = cacheState({ status: s(r.status) ?? "", stale: r.stale === true, expires_at: s(r.expires_at) })
        const err = asRecord(r.error)
        return (
          <li key={i} className="flex flex-wrap items-center gap-2">
            <span className="font-medium">{s(r.provider) ?? "?"}</span>
            <Tag tone={r.status === "ok" ? undefined : "med"}>{s(r.status) ?? "?"}</Tag>
            {s(r.assessment) && <Tag tone={r.assessment === "flagged" ? "high" : undefined}>{s(r.assessment)}</Tag>}
            <Tag tone={st === "stale" ? "med" : undefined}>{st}</Tag>
            {s(r.fetched_at) && <span className="text-[11px] text-muted-foreground">fetched {fmtTime(s(r.fetched_at))}</span>}
            {s(r.expires_at) && <span className="text-[11px] text-muted-foreground">cache until {fmtTime(s(r.expires_at))}</span>}
            {err && <span className="text-[11px] text-med">{s(err.code)}: {s(err.message)}</span>}
          </li>
        )
      })}
    </ul>
  )
}

function AiInterpretationView({
  e,
  onEvidence,
  known,
  onRecommendation,
}: {
  e: Evidence
  onEvidence?: (id: string) => void
  known?: Set<string>
  onRecommendation?: (r: Recommendation) => void
}) {
  const ai = aiInterpretation(e)
  const [open, setOpen] = useState(false)
  const full = useV1Query(open && ai ? `analysis:${ai.analysis_id}` : null, (signal) => getAnalysis(ai!.analysis_id, { signal }))
  if (!ai) return <p className="text-xs text-high">This model interpretation does not have the expected shape and is not shown.</p>
  const r = full.data ? analysisResult(full.data) : null
  return (
    <div className="my-2 grid gap-1">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="font-medium">{VERDICT_LABEL[ai.verdict]}</span>
        <Tag>{ai.confidence} confidence</Tag>
        {ai.status && ai.status !== "completed" && <Tag tone="med">{ai.status}</Tag>}
        {ai.locality && <span className="text-[11px] text-muted-foreground">{ai.locality}</span>}
      </div>
      <p className="text-xs break-words whitespace-pre-wrap">{ai.summary}</p>
      {ai.evidence_refs.length > 0 && (
        <span className="flex flex-wrap gap-1.5 text-[10px]">
          Cites:
          {ai.evidence_refs.map((r) =>
            onEvidence && known?.has(r) ? (
              <button key={r} type="button" className="font-mono text-info hover:underline" onClick={() => onEvidence(r)}>
                {r}
              </button>
            ) : (
              <span key={r} className="font-mono text-muted-foreground">
                {r}
              </span>
            ),
          )}
        </span>
      )}
      {!open ? (
        <button type="button" className="justify-self-start text-[11px] text-info hover:underline" onClick={() => setOpen(true)}>
          Show the full analysis (claims, contrary evidence, unknowns)
        </button>
      ) : full.error ? (
        <ErrorNotice error={full.error} onRetry={full.reload} />
      ) : !full.data ? (
        <Loading label="Loading analysis…" />
      ) : r?.kind === "verdict" ? (
        <VerdictView v={r.value} onEvidence={onEvidence} knownEvidence={known} onRecommendation={onRecommendation} />
      ) : (
        <p className="text-xs text-high">The analysis result did not pass validation and is not shown.</p>
      )}
    </div>
  )
}

export function EvidenceCard({
  e,
  focused,
  onEvidence,
  known,
  onRecommendation,
}: {
  e: Evidence
  focused?: boolean
  onEvidence?: (id: string) => void
  known?: Set<string>
  onRecommendation?: (r: Recommendation) => void
}) {
  const ref = useRef<HTMLElement>(null)
  useEffect(() => {
    if (focused) {
      ref.current?.scrollIntoView({ block: "nearest" })
      ref.current?.focus({ preventScroll: true })
    }
  }, [focused])
  const data = asRecord(e.data)
  const intel = intelEvidence(e)
  const p = e.provenance
  const model = data && (s(data.model) || s(data.provider_id)) ? [s(data.provider_id), s(data.model)].filter(Boolean).join(" / ") : null
  return (
    <article
      ref={ref}
      tabIndex={-1}
      aria-label={`Evidence ${e.kind}`}
      className={cn("rounded-lg border px-3 py-2.5 outline-none", focused && "border-ring", e.superseded_by && "opacity-60")}
    >
      <header className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-xs font-medium">{e.kind}</span>
        <TrustTag t={e.trust_class} />
        {e.superseded_by && <Tag>superseded</Tag>}
        <span className="flex-1" />
        <span className="text-[11px] text-muted-foreground">observed {fmtTime(e.observed_at)}</span>
      </header>
      <DL
        rows={[
          ["Source", e.source],
          ["Collected by", [p.tool, p.tool_version && `v${p.tool_version}`].filter(Boolean).join(" ") || "unknown"],
          ...(p.collected_at ? [["Collected at", fmtTime(p.collected_at)] as [string, ReactNode]] : []),
          ...(model ? [["Model", model] as [string, ReactNode]] : []),
          ["Digest", <CopyValue key="d" value={e.digest} />],
          ["Id", <CopyValue key="i" value={e.id} />],
          ...(e.supersedes ? [["Supersedes", <CopyValue key="s" value={e.supersedes} />] as [string, ReactNode]] : []),
          ...(e.superseded_by ? [["Superseded by", <CopyValue key="b" value={e.superseded_by} />] as [string, ReactNode]] : []),
        ]}
      />
      {data && e.kind.startsWith("observation.") && <RecordView kind={e.kind} data={data} />}
      {intel?.indicator && (
        <p className="mt-1 flex flex-wrap items-center gap-2 text-xs">
          <span className="text-[10px] text-muted-foreground uppercase">{intel.indicator.type}</span>
          <CopyValue value={intel.indicator.value} />
        </p>
      )}
      {intel && <IntelResults results={intel.results} />}
      {data && <Citations data={data} />}
      {e.kind === "ai.interpretation" && <AiInterpretationView e={e} onEvidence={onEvidence} known={known} onRecommendation={onRecommendation} />}
      {e.limitations.length > 0 && (
        <div className="my-2">
          <div className="mb-0.5 text-[11px] text-muted-foreground">Limitations</div>
          <ul className="list-disc pl-4 text-[11px] text-muted-foreground">
            {e.limitations.map((l, i) => (
              <li key={i} className="break-words">
                {l}
              </li>
            ))}
          </ul>
        </div>
      )}
      <details className="mt-1">
        <summary className="cursor-pointer text-[11px] text-muted-foreground">Raw data (untrusted, shown as text)</summary>
        <JsonText value={e.data} className="mt-1" />
      </details>
    </article>
  )
}

const PAGE = 50

export function EvidenceTab({
  evidence,
  total,
  latestVerdict,
  focus,
  onEvidence,
  onRecommendation,
}: {
  evidence: Evidence[]
  total: number | null
  latestVerdict: Verdict | null
  focus: string | null
  onEvidence: (id: string) => void
  onRecommendation?: (r: Recommendation) => void
}) {
  const [trust, setTrust] = useState<"" | TrustClass>("")
  const [q, setQ] = useState("")
  const [showSuperseded, setShowSuperseded] = useState(false)
  const [shown, setShown] = useState(PAGE)
  const known = useMemo(() => new Set(evidence.map((e) => e.id)), [evidence])
  const { contradictions, unknowns } = useMemo(() => collectContradictions(evidence, latestVerdict), [evidence, latestVerdict])
  const ql = q.trim().toLowerCase()
  const rows = evidence.filter(
    (e) => (showSuperseded || !e.superseded_by || e.id === focus) && (!trust || e.trust_class === trust) && (!ql || `${e.kind} ${e.source} ${e.id}`.toLowerCase().includes(ql)),
  )
  // Keep a focused card reachable even when it sits beyond the rendered window.
  const focusIdx = focus ? rows.findIndex((e) => e.id === focus) : -1
  const limit = Math.max(shown, focusIdx + 1)
  const counts = TRUST_CLASSES.map((t) => [t, evidence.filter((e) => e.trust_class === t && !e.superseded_by).length] as const)
  return (
    <div className="grid gap-3">
      <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
        {counts.map(([t, n]) => (
          <span key={t}>
            {TRUST_LABEL[t]} <span className="tnum font-mono text-foreground">{n}</span>
          </span>
        ))}
        {total !== null && total > evidence.length && <span className="text-med">Loaded the first {evidence.length} of {total}.</span>}
      </div>
      {contradictions.length > 0 && (
        <section aria-label="Contradictory evidence" className="rounded-lg border border-med/40 px-3 py-2.5">
          <H3 className="mt-0">Contradictory evidence</H3>
          <ul className="grid gap-1.5 text-xs">
            {contradictions.map((c, i) => (
              <li key={i} className="grid gap-0.5">
                <span className="break-words">{c.text}</span>
                <span className="flex flex-wrap gap-1.5 text-[10px] text-muted-foreground">
                  {c.source}
                  {c.refs.map((r) => (
                    <button key={r} type="button" className="font-mono text-info hover:underline" onClick={() => onEvidence(r)}>
                      {r}
                    </button>
                  ))}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}
      {unknowns.length > 0 && (
        <section aria-label="Unknowns" className="rounded-lg border px-3 py-2.5">
          <H3 className="mt-0">Unknowns</H3>
          <p className="mb-1 text-[11px] text-muted-foreground">Unknown is not clean: these gaps limit every conclusion.</p>
          <ul className="list-disc pl-4 text-xs">
            {unknowns.map((u, i) => (
              <li key={i} className="break-words">
                {u}
              </li>
            ))}
          </ul>
        </section>
      )}
      <div className="flex flex-wrap items-center gap-3">
        <Input
          type="search"
          aria-label="Filter evidence by kind, source or id"
          placeholder="Filter by kind, source, id"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          className="w-60"
        />
        <select aria-label="Trust class" className={nativeSelectClass} value={trust} onChange={(e) => setTrust(e.target.value as TrustClass | "")}>
          <option value="">All trust classes</option>
          {TRUST_CLASSES.map((t) => (
            <option key={t} value={t}>
              {TRUST_LABEL[t]}
            </option>
          ))}
        </select>
        <ToggleLabel checked={showSuperseded} onChange={setShowSuperseded}>
          Show superseded
        </ToggleLabel>
      </div>
      {rows.length ? (
        rows.slice(0, limit).map((e) => <EvidenceCard key={e.id} e={e} focused={focus === e.id} onEvidence={onEvidence} known={known} onRecommendation={onRecommendation} />)
      ) : (
        <Muted>No evidence matches.</Muted>
      )}
      {rows.length > limit && (
        <button type="button" className="justify-self-start text-xs text-info hover:underline" onClick={() => setShown(limit + PAGE)}>
          Show {Math.min(PAGE, rows.length - limit)} more of {rows.length - limit} remaining
        </button>
      )}
    </div>
  )
}
