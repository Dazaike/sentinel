import { createContext, useContext } from "react"
import type { TargetResult } from "./targets"

export interface ExplainApi {
  /** Creates an investigation for the target (a point-in-time snapshot) and opens it. */
  explain: (t: TargetResult) => Promise<void>
  busy: boolean
}

export const ExplainContext = createContext<ExplainApi | null>(null)

export function useExplain() {
  const v = useContext(ExplainContext)
  if (!v) throw new Error("useExplain needs ExplainProvider")
  return v
}
