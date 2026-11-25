import { useState, type MouseEvent, type ReactNode } from "react"
import { InvestigationIcon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { Icon } from "@/components/common"
import { useDialogs } from "@/components/confirm"
import { createInvestigation } from "@/lib/v1/api"
import { describeError } from "@/lib/v1/errors"
import { ExplainContext, useExplain } from "./explainContext"
import type { TargetResult } from "./targets"

export function ExplainProvider({ onOpen, children }: { onOpen: (investigationId: string) => void; children: ReactNode }) {
  const { notify } = useDialogs()
  const [busy, setBusy] = useState(false)
  const explain = async (t: TargetResult) => {
    if ("unavailable" in t) {
      await notify({ title: "Cannot explain this item", description: t.unavailable })
      return
    }
    setBusy(true)
    try {
      const inv = await createInvestigation(t.target)
      onOpen(inv.id)
    } catch (e) {
      const d = describeError(e)
      await notify({
        title: d.code === "not_found" ? "Item is gone" : `Could not start an investigation: ${d.title}`,
        description:
          d.code === "not_found" ? "It is no longer in the latest snapshot (the process exited, the connection closed, or the scan was rerun)." : d.message,
      })
    } finally {
      setBusy(false)
    }
  }
  return <ExplainContext.Provider value={{ explain, busy }}>{children}</ExplainContext.Provider>
}

/** "Explain" entry point used in the Inspector and scan tables: snapshots the item into a new investigation and opens it. */
export function ExplainButton({ target, label, icon }: { target: () => TargetResult; label: string; icon?: boolean }) {
  const { explain, busy } = useExplain()
  const onClick = (e: MouseEvent) => {
    e.stopPropagation()
    void explain(target())
  }
  const glyph = busy ? <Spinner className="size-3.5" /> : <Icon icon={InvestigationIcon} className="size-3.5" />
  if (!icon)
    return (
      <Button variant="outline" disabled={busy} onClick={onClick}>
        {glyph}
        {label}
      </Button>
    )
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button type="button" variant="ghost" size="icon-sm" aria-label={label} disabled={busy} className="text-muted-foreground" onClick={onClick}>
          {glyph}
        </Button>
      </TooltipTrigger>
      <TooltipContent>{label}</TooltipContent>
    </Tooltip>
  )
}
