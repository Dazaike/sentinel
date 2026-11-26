import type { ReactNode } from "react"
import { SevBadge } from "@/components/sev"
import { AiPanel } from "@/features/analysis/AiPanel"
import { AnalysisMeta, VerdictView, type Recommendation } from "@/features/analysis/views"
import { JobStateTag } from "@/features/analysis/JobProgress"
import { ErrorNotice, H3, Loading, Muted, Tag } from "@/features/shared/kit"
import { fmtTime } from "@/lib/format"
import { analysisFreshness, TRUST_LABEL, type Freshness } from "@/lib/v1/present"
import { analysisResult, TRUST_CLASSES, type Analysis, type Evidence, type Investigation, type Job } from "@/lib/v1/types"
import type { V1Error } from "@/lib/v1/errors"
import { searchQuestion } from "./triage"
import { FolderResults, SearchResults } from "./TriageViews"

function Card({ title, children, aside }: { title: string; children: ReactNode; aside?: ReactNode }) {
  return (
    <section aria-label={title} className="rounded-lg border px-3.5 py-3">
      <h3 className="mb-2 flex items-center gap-2 text-xs font-medium">
        {title}
        <span className="flex-1" />
        {aside}
      </h3>
      {children}
    </section>
  )
}

export function RuleSeverityCard({ inv }: { inv: Investigation }) {
  const r = inv.rule_severity
  const excluded = r.excluded !== null && r.excluded !== undefined
  return (
    <Card title="Rule severity" aside={<span className="text-[11px] font-normal text-muted-foreground">{r.source}</span>}>
      <div className="flex items-center gap-2">
        {r.severity === "none" ? <SevBadge sev="ok" label="none" /> : <SevBadge sev={r.severity} />}
        <span className="text-xs text-muted-foreground">deterministic rules at snapshot time{excluded ? " · excluded by the user" : ""}</span>
      </div>
      {r.flags.length > 0 && (
        <div className="mt-2 flex flex-col gap-1">
          {r.flags.map(([sev, why], i) => (
            <div key={i} className="flex items-start gap-2 text-xs">
              <SevBadge sev={sev} />
              <span className="break-words">{why}</span>
            </div>
          ))}
        </div>
      )}
      {r.excluded_flags.length > 0 && (
        <div className="mt-2 flex flex-col gap-1 opacity-55">
          <span className="text-[11px] text-muted-foreground">Flags suppressed by an exclusion (kept for history)</span>
          {r.excluded_flags.map(([sev, why], i) => (
            <div key={i} className="flex items-start gap-2 text-xs">
              <SevBadge sev={sev} />
              <span className="break-words line-through decoration-muted-foreground/60">{why}</span>
            </div>
          ))}
        </div>
      )}
    </Card>
  )
}

const FRESH_TEXT: Record<Freshness, { label: string; tone?: "med" | "ok"; hint: string }> = {
  current: { label: "current", tone: "ok", hint: "Based on exactly the evidence the model would see now." },
  stale: { label: "stale", tone: "med", hint: "The evidence the model would see has changed since this analysis (new, corrected or superseded evidence). Run it again to include it." },
  unknown: { label: "freshness unknown", hint: "Not all evidence could be loaded, so it cannot be checked whether the analysis is still current." },
}

function AiCard({
  analyses,
  evidence,
  digests,
  error,
  loading,
  onEvidence,
  onRecommendation,
}: {
  analyses: Analysis[]
  evidence: Evidence[]
  digests: Record<string, string>
  error: V1Error | null
  loading: boolean
  onEvidence: (id: string) => void
  onRecommendation?: (r: Recommendation) => void
}) {
  // Latest explain analysis that produced a result; failed ones are listed with their reason instead.
  const explains = analyses.filter((a) => a.kind === "ai.explain")
  const latest = explains.find((a) => a.result !== null && a.result !== undefined)
  const lastFailed = explains[0] && explains[0] !== latest && explains[0].failure ? explains[0] : null
  const r = latest ? analysisResult(latest) : null
  const fresh = latest ? analysisFreshness(latest, latest.mode ? (digests[latest.mode] ?? null) : null) : null
  return (
    <Card
      title="AI second opinion"
      aside={
        fresh && (
          <span title={FRESH_TEXT[fresh].hint}>
            <Tag tone={FRESH_TEXT[fresh].tone}>{FRESH_TEXT[fresh].label}</Tag>
          </span>
        )
      }
    >
      {error && <ErrorNotice error={error} />}
      {loading && !latest && <Loading label="Loading analyses…" />}
      {!loading && !latest && !error && <Muted>Not analyzed yet. An AI verdict is advisory only and never changes rule severity.</Muted>}
      {lastFailed?.failure && (
        <p className="mb-2 text-xs text-high">
          The latest run failed ({fmtTime(lastFailed.created_at)}): <span className="font-mono">{lastFailed.failure.code}</span> {lastFailed.failure.message}
        </p>
      )}
      {latest && r && (
        <>
          {r.kind === "verdict" ? (
            <VerdictView v={r.value} onEvidence={onEvidence} knownEvidence={new Set(evidence.map((e) => e.id))} onRecommendation={onRecommendation} />
          ) : (
            <p className="text-xs text-high">The stored result did not pass validation and is not shown{r.kind === "invalid" ? ` (${r.error})` : ""}.</p>
          )}
          {latest.status === "partial" && <p className="mt-1 text-[11px] text-med">Partial result: some claims were removed because they cited evidence that does not exist.</p>}
          <details className="mt-2">
            <summary className="cursor-pointer text-[11px] text-muted-foreground">Model, version and usage · {fmtTime(latest.created_at)}</summary>
            <AnalysisMeta a={latest} />
            {latest.limitations.length > 0 && (
              <ul className="list-disc pl-4 text-[11px] text-muted-foreground">
                {latest.limitations.map((l, i) => (
                  <li key={i}>{l}</li>
                ))}
              </ul>
            )}
          </details>
          {fresh && <p className="mt-1 text-[11px] text-muted-foreground">{FRESH_TEXT[fresh].hint}</p>}
        </>
      )}
    </Card>
  )
}

/** Which kinds of evidence exist, by trust class and source family. Lists gaps; no percentage. */
function Completeness({ evidence }: { evidence: Evidence[] }) {
  const cur = evidence.filter((e) => !e.superseded_by)
  const has = (prefix: string) => cur.some((e) => e.kind.startsWith(prefix))
  const families: [string, string, boolean][] = [
    ["Snapshot", "observation.", has("observation.")],
    ["Static analysis", "static.", has("static.")],
    ["Threat intelligence", "intel.", has("intel.")],
    ["AI interpretation", "ai.", has("ai.")],
    ["Rule decisions", "rules.", has("rules.")],
  ]
  return (
    <Card title="Evidence completeness">
      <ul className="grid gap-1 text-xs">
        {families.map(([label, prefix, ok]) => (
          <li key={prefix} className="flex items-center gap-2">
            <span aria-hidden="true" className={ok ? "text-ok" : "text-muted-foreground"}>
              {ok ? "✓" : "–"}
            </span>
            <span>{label}</span>
            <span className="text-muted-foreground">{ok ? "present" : "not collected"}</span>
          </li>
        ))}
      </ul>
      <p className="mt-2 text-[11px] text-muted-foreground">
        {TRUST_CLASSES.map((t) => `${TRUST_LABEL[t]}: ${cur.filter((e) => e.trust_class === t).length}`).join(" · ")}
      </p>
    </Card>
  )
}

export function OverviewTab({
  inv,
  evidence,
  digests,
  analyses,
  jobs,
  aiError,
  aiLoading,
  onEvidence,
  onAnalysis,
  onRecommendation,
  onChanged,
}: {
  inv: Investigation
  evidence: Evidence[]
  digests: Record<string, string>
  analyses: Analysis[]
  jobs: Job[]
  aiError: V1Error | null
  aiLoading: boolean
  onEvidence: (id: string) => void
  onAnalysis: () => void
  onRecommendation?: (r: Recommendation) => void
  /** Called after a triage job finished or was restarted. */
  onChanged: () => void
}) {
  const triage = inv.target.type === "search" || inv.target.type === "folder"
  return (
    <div className="grid gap-3">
      {inv.target.type === "search" && <SearchResults inv={inv} evidence={evidence} onChanged={onChanged} />}
      {inv.target.type === "folder" && <FolderResults inv={inv} evidence={evidence} onChanged={onChanged} />}
      <p className="text-[11px] text-muted-foreground">
        {triage
          ? "Results are leads gathered by Sentinel's fixed rules. The AI can explain them below; it is a separate, qualitative second opinion."
          : "Rule severity comes from Sentinel's deterministic rules. The AI verdict is a separate, qualitative second opinion."}
      </p>
      <div className="grid gap-3 xl:grid-cols-2">
        {!triage && <RuleSeverityCard inv={inv} />}
        <Completeness evidence={evidence} />
      </div>
      <AiCard analyses={analyses} evidence={evidence} digests={digests} error={aiError} loading={aiLoading} onEvidence={onEvidence} onRecommendation={onRecommendation} />
      <Card title="Ask the AI">
        <AiPanel
          investigationId={inv.id}
          onAnalysis={onAnalysis}
          onEvidence={onEvidence}
          known={new Set(evidence.map((e) => e.id))}
          initialQuestion={inv.target.type === "search" ? searchQuestion(inv) : undefined}
          webQuery={inv.target.label}
          onChanged={onChanged}
        />
      </Card>
      {jobs.length > 0 && (
        <section aria-label="Jobs">
          <H3>Jobs for this investigation</H3>
          <ul className="grid gap-1 text-xs">
            {jobs.slice(0, 20).map((j) => (
              <li key={j.id} className="flex flex-wrap items-center gap-2">
                <JobStateTag state={j.state} />
                <span className="font-mono">{j.type}</span>
                <span className="text-muted-foreground">{fmtTime(j.created_at)}</span>
                {j.error && <span className="break-words text-high">{j.error.message}</span>}
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  )
}
