import { getFeatures } from "@/lib/v1/api"
import type { Features } from "@/lib/v1/types"
import { useV1Query } from "./useV1"

/** `GET /features` (flags and actions with the server's reasons). */
export const useFeatures = () => useV1Query("features", (signal) => getFeatures({ signal }))

/** The server's reason a flag or action is unavailable/disabled, or null when it is usable (or unknown). */
export function unavailableReason(f: Features | null, name: string): string | null {
  if (!f) return null
  const action = f.actions.find((a) => a.name === name)
  if (action && !action.enabled) return action.reason || "Disabled by the server."
  const flag = f.features[name]
  if (flag && !flag.available) return flag.reason || "Not available in this build."
  return null
}
