import { useEffect, useState } from "react"
import { getAnalysis, getInvestigation, listEvidence, listJobs } from "@/lib/v1/api"
import { V1Error } from "@/lib/v1/errors"
import { bundleDigest } from "@/lib/v1/present"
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

/** AI analyses for an investigation, discovered through its jobs' result refs (newest first). */
async function analysesFor(id: string, signal: AbortSignal): Promise<{ jobs: Job[]; analyses: Analysis[]; errors: V1Error[] }> {
  const jobs = (await listJobs({ investigation_id: id, limit: 50 }, { signal })).items
  const ids = [...new Set(jobs.flatMap((j) => j.result_refs.filter((r) => r.kind === "analysis").map((r) => r.id)))].slice(0, 10)
  const analyses: Analysis[] = []
  const errors: V1Error[] = []
  for (const aid of ids) {
    try {
      analyses.push(await getAnalysis(aid, { signal }))
    } catch (e) {
      if (e instanceof V1Error && e.code === "aborted") throw e
      if (e instanceof V1Error) errors.push(e)
    }
  }
  analyses.sort((a, b) => (a.created_at < b.created_at ? 1 : -1))
  return { jobs, analyses, errors }
}

export function useInvestigationData(id: string) {
  const inv = useV1Query(`inv:${id}`, (signal) => getInvestigation(id, { signal }))
  const evidence = useV1Query(`ev:${id}`, (signal) => allEvidence(id, signal))
  const ai = useV1Query(`ai:${id}`, (signal) => analysesFor(id, signal))
  const [digest, setDigest] = useState<{ for: Evidence[]; value: string | null } | null>(null)
  const items = evidence.data?.items ?? null
  const complete = evidence.data ? evidence.data.total === null || evidence.data.items.length >= evidence.data.total : false

  useEffect(() => {
    if (!items || !complete) return
    let live = true
    bundleDigest(items).then(
      (value) => live && setDigest({ for: items, value }),
      () => live && setDigest({ for: items, value: null }),
    )
    return () => {
      live = false
    }
  }, [items, complete])

  return {
    inv,
    evidence,
    ai,
    /** Current evidence bundle digest (null when unknown: not all evidence loaded, or hashing unavailable). */
    digest: digest && digest.for === items ? digest.value : null,
    reloadAll: () => {
      inv.reload()
      evidence.reload()
      ai.reload()
    },
  }
}
