import { useEffect } from "react"

/** Calls `reload` every `ms` while mounted; the query keeps showing its previous data between reloads. */
export function usePoll(reload: () => void, ms = 3000) {
  useEffect(() => {
    const t = setInterval(reload, ms)
    return () => clearInterval(t)
  }, [reload, ms])
}
