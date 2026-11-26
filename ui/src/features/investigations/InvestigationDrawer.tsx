import { lazy, Suspense, useMemo, useState, type ReactNode } from "react"
import { Cancel01Icon, RefreshIcon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { Icon } from "@/components/common"
import { ResearchTab } from "@/features/research/ResearchTab"
import { RulesTab } from "@/features/rules/RulesTab"
import { StaticTab } from "@/features/static/StaticTab"
import { CopyValue, ErrorNotice, Loading, nativeSelectClass, textareaClass } from "@/features/shared/kit"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/features/shared/layout"
import { useAction } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { updateInvestigation } from "@/lib/v1/api"
import { analysisResult, INVESTIGATION_STATUSES, type Investigation, type InvestigationStatus } from "@/lib/v1/types"
import { useInvestigationData } from "./data"
import { STATUS_LABEL } from "./evidence"
import { EvidenceTab } from "./EvidenceTab"
import { OverviewTab } from "./OverviewTab"
import { useRecommendationActions } from "./recommendations"
import { TARGET_LABEL } from "./triage"

// Advanced tabs load on first use (separate chunks).
const BehaviorTab = lazy(() => import("@/features/history/BehaviorTab").then((m) => ({ default: m.BehaviorTab })))
const TimelineTab = lazy(() => import("@/features/history/TimelineTab").then((m) => ({ default: m.TimelineTab })))
const GraphTab = lazy(() => import("@/features/history/GraphTab").then((m) => ({ default: m.GraphTab })))
const HistoryTab = lazy(() => import("@/features/history/HistoryTab").then((m) => ({ default: m.HistoryTab })))
const ReplayExportTab = lazy(() => import("@/features/history/replay").then((m) => ({ default: m.ReplayExportTab })))

const TABS = [
  { v: "overview", label: "Overview" },
  { v: "evidence", label: "Evidence" },
  { v: "research", label: "Research" },
  { v: "static", label: "Static & deep" },
  { v: "behavior", label: "Behavior" },
  { v: "timeline", label: "Timeline" },
  { v: "graph", label: "Graph" },
  { v: "rules", label: "Rules" },
  { v: "history", label: "History" },
  { v: "report", label: "Replay & export" },
] as const

const Lazy = ({ children }: { children: ReactNode }) => <Suspense fallback={<Loading />}>{children}</Suspense>

function ReviewState({ inv, onSaved }: { inv: Investigation; onSaved: () => void }) {
  const [notes, setNotes] = useState(inv.notes)
  const act = useAction()
  const save = (body: { status?: InvestigationStatus; notes?: string }) =>
    act.run(async () => {
      await updateInvestigation(inv.id, { ...body, expected_revision: inv.revision })
      onSaved()
    })
  return (
    <div className="grid gap-2">
      <label className="flex items-center gap-2 text-xs">
        Review state
        <select className={nativeSelectClass} value={inv.status} disabled={act.busy} onChange={(e) => void save({ status: e.target.value as InvestigationStatus })}>
          {INVESTIGATION_STATUSES.map((s) => (
            <option key={s} value={s}>
              {STATUS_LABEL[s]}
            </option>
          ))}
        </select>
        {act.busy && <Spinner className="size-3" />}
      </label>
      <details>
        <summary className="cursor-pointer text-xs text-muted-foreground">Notes{inv.notes ? "" : " (none)"}</summary>
        <form
          className="mt-1.5 grid gap-1.5"
          onSubmit={(e) => {
            e.preventDefault()
            void save({ notes })
          }}
        >
          <textarea aria-label="Investigation notes" className={textareaClass} value={notes} maxLength={10000} onChange={(e) => setNotes(e.target.value)} />
          <div>
            <Button type="submit" variant="outline" size="sm" disabled={act.busy || notes === inv.notes}>
              Save notes
            </Button>
          </div>
        </form>
      </details>
      {act.error && <ErrorNotice error={act.error} />}
    </div>
  )
}

export function InvestigationDrawer({ id, onClose, onChanged }: { id: string; onClose: () => void; onChanged: () => void }) {
  const d = useInvestigationData(id)
  const [tab, setTab] = useState<string>("overview")
  // Tabs that run jobs stay mounted after their first visit so a running job keeps its progress view.
  const [seen, setSeen] = useState<ReadonlySet<string>>(() => new Set(["overview"]))
  const go = (v: string) => {
    setTab(v)
    if (!seen.has(v)) setSeen(new Set([...seen, v]))
  }
  const keep = (v: string) => (seen.has(v) ? true : undefined)
  const [focus, setFocus] = useState<string | null>(null)
  const evidence = useMemo(() => d.evidence.data?.items ?? [], [d.evidence.data])
  const evidenceIds = useMemo(() => new Set(evidence.map((e) => e.id)), [evidence])
  const analyses = d.ai.data?.analyses ?? []
  const latestExplain = analyses.find((a) => a.kind === "ai.explain" && a.result !== null)
  const latestResult = latestExplain ? analysisResult(latestExplain) : null
  const latestVerdict = latestResult?.kind === "verdict" ? latestResult.value : null
  const inv = d.inv.data
  const refresh = () => {
    d.reloadAll()
    onChanged()
  }
  const showEvidence = (eid: string) => {
    setFocus(eid)
    go("evidence")
  }
  const rec = useRecommendationActions({ inv: inv ?? null, evidence, goTab: go, onChanged: refresh })

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <header className="flex items-start gap-2 border-b px-4 py-3">
        <div className="min-w-0 flex-1">
          <div className="font-mono text-[11px] text-muted-foreground">{inv ? `${TARGET_LABEL[inv.target.type]} investigation` : "Investigation"}</div>
          <h2 className="text-[15px] font-medium break-all">{inv?.target.label ?? id}</h2>
          {inv && (
            <div className="mt-0.5 flex flex-wrap items-center gap-x-3 text-[11px] text-muted-foreground">
              <CopyValue value={inv.id} />
              <span>snapshot {fmtTime(inv.created_at)}</span>
              <span>updated {fmtTime(inv.updated_at)}</span>
            </div>
          )}
        </div>
        <Button variant="ghost" size="icon-sm" aria-label="Reload investigation" onClick={refresh}>
          <Icon icon={RefreshIcon} className="size-3.5" />
        </Button>
        <Button variant="ghost" size="icon-sm" aria-label="Close investigation" onClick={onClose}>
          <Icon icon={Cancel01Icon} className="size-3.5" />
        </Button>
      </header>
      {d.inv.error && <ErrorNotice error={d.inv.error} onRetry={d.inv.reload} className="mx-4" />}
      {!inv && d.inv.loading && (
        <div className="px-4">
          <Loading />
        </div>
      )}
      {inv && (
        <>
          <div className="border-b px-4 py-2.5">
            <ReviewState key={`${inv.id}:${inv.revision}`} inv={inv} onSaved={refresh} />
          </div>
          <div className="grid gap-2 px-4 pt-2 empty:hidden">{rec.node}</div>
          <Tabs value={tab} onValueChange={go} className="flex min-h-0 flex-1 flex-col">
            <TabsList aria-label="Investigation sections">
              {TABS.map((t) => (
                <TabsTrigger key={t.v} value={t.v}>
                  {t.label}
                </TabsTrigger>
              ))}
            </TabsList>
            <TabsContent value="overview" forceMount={keep("overview")}>
              {d.evidence.error && <ErrorNotice error={d.evidence.error} onRetry={d.evidence.reload} />}
              <OverviewTab
                inv={inv}
                evidence={evidence}
                digests={d.digests}
                analyses={analyses}
                jobs={d.ai.data?.jobs ?? []}
                aiError={d.ai.error ?? d.ai.data?.analysesError ?? null}
                aiLoading={d.ai.loading}
                onEvidence={showEvidence}
                onRecommendation={rec.onRecommendation}
                onChanged={refresh}
                onAnalysis={() => {
                  d.ai.reload()
                  d.evidence.reload()
                }}
              />
            </TabsContent>
            <TabsContent value="evidence">
              {d.evidence.error && <ErrorNotice error={d.evidence.error} onRetry={d.evidence.reload} />}
              {d.evidence.loading && !d.evidence.data ? (
                <Loading />
              ) : (
                <EvidenceTab evidence={evidence} total={d.evidence.data?.total ?? null} latestVerdict={latestVerdict} focus={focus} onEvidence={setFocus} onRecommendation={rec.onRecommendation} />
              )}
            </TabsContent>
            <TabsContent value="research" forceMount={keep("research")}>
              <ResearchTab investigationId={inv.id} evidence={evidence} onChanged={() => d.evidence.reload()} />
            </TabsContent>
            <TabsContent value="static" forceMount={keep("static")}>
              <StaticTab investigationId={inv.id} evidence={evidence} onChanged={() => d.evidence.reload()} />
            </TabsContent>
            <TabsContent value="rules">
              <RulesTab investigationId={inv.id} evidenceIds={evidenceIds} analyses={analyses} />
            </TabsContent>
            <TabsContent value="behavior">
              <Lazy>
                <BehaviorTab investigationId={inv.id} targetArtifactId={inv.target.type === "artifact" ? inv.target.id : null} evidence={evidence} />
              </Lazy>
            </TabsContent>
            <TabsContent value="timeline">
              <Lazy>
                <TimelineTab investigationId={inv.id} onEvidence={showEvidence} />
              </Lazy>
            </TabsContent>
            <TabsContent value="graph">
              <Lazy>
                <GraphTab investigationId={inv.id} />
              </Lazy>
            </TabsContent>
            <TabsContent value="history">
              <Lazy>
                <HistoryTab investigationId={inv.id} evidenceIds={evidenceIds} />
              </Lazy>
            </TabsContent>
            <TabsContent value="report" forceMount={keep("report")}>
              <Lazy>
                <ReplayExportTab investigationId={inv.id} />
              </Lazy>
            </TabsContent>
          </Tabs>
        </>
      )}
    </div>
  )
}
