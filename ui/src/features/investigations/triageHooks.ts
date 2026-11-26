import { useEffect, useRef, useState } from "react"
import { isTerminal } from "@/lib/v1/jobs"
import type { Job } from "@/lib/v1/types"

/** The same job object while its id is unchanged, so a progress view keeps following it across list reloads. */
export function useStableJob(job: Job | null): Job | null {
  const [stable, setStable] = useState<Job | null>(job)
  if ((job?.id ?? null) !== (stable?.id ?? null)) setStable(job)
  return stable
}

/** Re-runs `reload` every `ms` while the job is not finished, so partial results appear as they are found. */
export function usePollWhileRunning(job: Job | null, reload: () => void, ms = 2500) {
  const running = job !== null && !isTerminal(job.state)
  const fn = useRef(reload)
  useEffect(() => {
    fn.current = reload
  })
  useEffect(() => {
    if (!running) return
    const t = setInterval(() => fn.current(), ms)
    return () => clearInterval(t)
  }, [running, ms])
}
