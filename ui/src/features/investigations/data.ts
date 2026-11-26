import { useEffect, useState } from "react"
import { getInvestigation, listAnalyses, listEvidence, listJobs } from "@/lib/v1/api"
import { V1Error } from "@/lib/v1/errors"
import { aiContextDigest } from "@/lib/v1/present"
import type { Analysis, Evidence, Job } from "@/lib/v1/types"
import { useV1Query } from "@/features/shared/useV1"

/** Evidence pages fetched for one investigation (server max page size is 200). */
const EVIDENCE_PAGES = 5

async function allEvidence(id: string, signal: AbortSignal) {
  const items: Evidence[] = []
  let total: number | null = null
  for (let p = 0; p < EVIDENCE_PAGES; p++) {
    const r = await listEvidence(id, { limit: 200, offset: p * 200 }, { signal })
    items.push(...r.items)
    total = r.page.total
    if (r.items.length < 200 || (total !== null && items.length >= total)) break
  }
  return { items, total }
}

/**
 * AI analyses (`GET /analysis?investigation_id=`, newest first, all kinds) and the investigation's jobs.
 * A missing AI package (404) is reported as an error on `analyses` only; jobs still load.
 */
async function aiAndJobs(id: string, signal: AbortSignal): Promise<{ jobs: Job[]; analyses: Analysis[]; analysesError: V1Error | null }> {
  const jobs = (await listJobs({ investigation_id: id, limit: 50 }, { signal })).items
  try {
    const analyses = (await listAnalyses({ investigation_id: id, limit: 50 }, { signal })).items
    return { jobs, analyses, analysesError: null }
  } catch (e) {
    if (e instanceof V1Error && e.code !== "aborted") return { jobs, analyses: [], analysesError: e }
    throw e
  }
}

export function useInvestigationData(id: string) {
  const inv = useV1Query(`inv:${id}`, (signal) => getInvestigation(id, { signal }))
  const evidence = useV1Query(`ev:${id}`, (signal) => allEvidence(id, signal))
  const ai = useV1Query(`ai:${id}`, (signal) => aiAndJobs(id, signal))
  const [digests, setDigests] = useState<{ for: Evidence[]; value: Record<string, string> } | null>(null)
  const items = evidence.data?.items ?? null
  const complete = evidence.data ? evidence.data.total === null || evidence.data.items.length >= evidence.data.total : false

  useEffect(() => {
    if (!items || !complete) return
    let live = true
    Promise.all([aiContextDigest(items, "quick"), aiContextDigest(items, "deep")]).then(
      ([quick, deep]) => live && setDigests({ for: items, value: { quick, deep } }),
      () => live && setDigests({ for: items, value: {} }),
    )
    return () => {
      live = false
    }
  }, [items, complete])

  return {
    inv,
    evidence,
    ai,
    /** Evidence digest an AI analysis in each mode would record now (missing when not all evidence is loaded). */
    digests: digests && digests.for === items ? digests.value : {},
    reloadAll: () => {
      inv.reload()
      evidence.reload()
      ai.reload()
    },
  }
}
