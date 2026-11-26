import { createContext, useContext } from "react"
import type { View } from "@/lib/types"

export type NewInvestigationMode = "ask" | "folder" | "file"

/** In-app navigation shared by every screen. Provided once by App; screens never reach into App state directly. */
export interface AppNav {
  go: (v: View) => void
  /** Open the investigations screen with this investigation's drawer. */
  openInvestigation: (id: string) => void
  /** Open the Sandbox lab with a registered artifact already chosen (or empty). */
  openSandbox: (artifactId?: string) => void
  /** Open a scan module's output and focus one line of it. */
  openScan: (moduleId: string, line?: number) => void
  /** Open the "New investigation" dialog, optionally on a tab and prefilled. */
  newInvestigation: (initial?: { mode?: NewInvestigationMode; query?: string; path?: string }) => void
}

export const NavContext = createContext<AppNav | null>(null)

export function useAppNav(): AppNav {
  const n = useContext(NavContext)
  if (!n) throw new Error("useAppNav must be used inside <NavContext.Provider>")
  return n
}
