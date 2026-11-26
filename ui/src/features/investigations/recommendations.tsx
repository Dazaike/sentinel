import { useMemo, useState, type ReactNode } from "react"
import type { Recommendation } from "@/features/analysis/views"
import { ErrorNotice } from "@/features/shared/kit"
import { useAppNav } from "@/features/shared/nav"
import { useAction } from "@/features/shared/useV1"
import { createWatchlist, startStatic, updateInvestigation } from "@/lib/v1/api"
import type { Evidence, Investigation } from "@/lib/v1/types"
import { collectMorePlan, digDeeperPlan, emptySubject, subjectOf, TAB_LABEL, watchTarget, type Subject } from "./recommendationPlan"
import { NoticeBar, RemovalDialog, type Notice } from "./RecommendationViews"
import { analyzeFile, ensureArtifact } from "./triage"

/**
 * Click handlers for the AI verdict's recommendation buttons. Every handler runs only on a click, uses an existing
 * endpoint and never deletes or changes anything on the PC. `node` renders the confirmation and the removal dialog.
 */
export function useRecommendationActions({
  inv,
  evidence,
  goTab,
  onChanged,
}: {
  inv: Investigation | null
  evidence: Evidence[]
  goTab: (tab: string) => void
  onChanged: () => void
}): { onRecommendation: (r: Recommendation) => void; busy: boolean; node: ReactNode } {
  const nav = useAppNav()
  const act = useAction()
  const [notice, setNotice] = useState<Notice | null>(null)
  const [removal, setRemoval] = useState<Subject | null>(null)
  const subject = useMemo(() => (inv ? subjectOf(inv, evidence) : emptySubject()), [inv, evidence])

  const openTab = (tab: string, text: string) => {
    goTab(tab)
    setNotice({ text: text || `Opened ${TAB_LABEL[tab] ?? tab}.` })
  }

  const onRecommendation = (r: Recommendation) => {
    if (!inv) return
    setNotice(null)
    switch (r.kind) {
      case "investigate": {
        const plan = digDeeperPlan(inv, subject)
        if (plan.action === "tab") return openTab(plan.tab, plan.text)
        void act.run(async () => {
          const res = await analyzeFile(plan.ref)
          setNotice({
            text: "Registered the file (its SHA-256 was calculated), started basic static analysis and opened a new investigation for it. Nothing was run.",
            action: { label: "Open it", run: () => nav.openInvestigation(res.investigationId) },
          })
        })
        return
      }
      case "monitor": {
        const w = watchTarget(inv, subject)
        if (!w) return setNotice({ text: "There is nothing specific here to watch for (no hash, path, address or name in the evidence)." })
        void act.run(async () => {
          await createWatchlist({ name: w.name, kind: w.kind, value: w.value, note: `From investigation ${inv.id}` })
          setNotice({ text: `Added to your watchlist: ${w.kind} ${w.value}. Sentinel only records a local note when it sees it again; it blocks nothing.` })
        })
        return
      }
      case "remove_manually":
        setRemoval(subject)
        return
      case "no_action":
        void act.run(async () => {
          await updateInvestigation(inv.id, { status: "closed", expected_revision: inv.revision })
          onChanged()
          setNotice({ text: "Marked as reviewed: this investigation is now closed. You can reopen it any time from the review state." })
        })
        return
      case "collect_more": {
        const plan = collectMorePlan(subject, evidence)
        if (plan.action === "tab") return openTab(plan.tab, plan.text)
        if (plan.action === "none") return setNotice({ text: plan.text })
        void act.run(async () => {
          const art = await ensureArtifact(plan.ref)
          await startStatic({ artifact_id: art.id, level: "basic", investigation_id: inv.id })
          onChanged()
          setNotice({ text: "Started basic static analysis of the file in this investigation. It reads the file's bytes only; nothing is run. The result appears under Evidence." })
        })
        return
      }
    }
  }

  const node = (
    <>
      {notice && <NoticeBar notice={notice} onClose={() => setNotice(null)} />}
      {act.error && <ErrorNotice error={act.error} />}
      {removal && <RemovalDialog subject={removal} onClose={() => setRemoval(null)} />}
    </>
  )
  return { onRecommendation, busy: act.busy, node }
}
