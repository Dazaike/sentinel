import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { ErrorNotice } from "@/features/shared/kit"
import { useAppNav } from "@/features/shared/nav"
import { useAction } from "@/features/shared/useV1"
import { analyzeFile, ensureArtifact, hitActions, investigateHit, type HitLike } from "./triage"

/**
 * Investigate / Analyze file / Run in sandbox for one hit or file row. Each is a click; none runs the file:
 * "Analyze file" reads its bytes (static analysis), "Run in sandbox" only opens the sandbox lab with the file chosen.
 */
export function RowActions({ item, label }: { item: HitLike; label: string }) {
  const nav = useAppNav()
  const act = useAction()
  const can = hitActions(item)
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {can.investigate && (
        <Button
          variant="outline"
          size="sm"
          disabled={act.busy}
          aria-label={`Investigate ${label}`}
          onClick={(e) => {
            e.stopPropagation()
            void act.run(async () => nav.openInvestigation(await investigateHit(item)))
          }}
        >
          {act.busy && <Spinner className="size-3" />}
          Investigate
        </Button>
      )}
      {can.analyze && (
        <Button
          variant="ghost"
          size="sm"
          disabled={act.busy}
          aria-label={`Analyze file ${label}`}
          title="Reads the file's bytes to list what it is made of. The file is not run."
          onClick={(e) => {
            e.stopPropagation()
            void act.run(async () => nav.openInvestigation((await analyzeFile(item)).investigationId))
          }}
        >
          Analyze file
        </Button>
      )}
      {can.sandbox && (
        <Button
          variant="ghost"
          size="sm"
          disabled={act.busy}
          aria-label={`Open ${label} in the sandbox lab`}
          title="Opens the sandbox lab with this file chosen. Nothing runs until you start a session there."
          onClick={(e) => {
            e.stopPropagation()
            void act.run(async () => nav.openSandbox((await ensureArtifact(item)).id))
          }}
        >
          Run in sandbox
        </Button>
      )}
      {act.error && <ErrorNotice error={act.error} className="basis-full" />}
    </div>
  )
}
