import { useEffect, useMemo, useRef } from "react"
import { Cancel01Icon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Icon } from "@/components/common"
import { CopyButton } from "@/features/shared/kit"
import { cn } from "@/lib/utils"
import { removalPlan, REMOVAL_STATEMENT, type Subject } from "./recommendationPlan"

const ENTER = "motion-safe:animate-in motion-safe:fade-in-0 motion-safe:slide-in-from-bottom-1 motion-safe:duration-200"

export interface Notice {
  text: string
  /** Optional follow-up, e.g. open the investigation that was just created. */
  action?: { label: string; run: () => void }
}

/** Small confirmation of what a recommendation button just did. Fades away by itself unless it carries a follow-up button. */
export function NoticeBar({ notice, onClose }: { notice: Notice; onClose: () => void }) {
  const close = useRef(onClose)
  useEffect(() => {
    close.current = onClose
  })
  useEffect(() => {
    if (notice.action) return
    const t = setTimeout(() => close.current(), 9000)
    return () => clearTimeout(t)
  }, [notice])
  return (
    <div role="status" className={cn("flex items-start gap-2 rounded-lg border border-ok/40 bg-ok/5 px-3 py-2 text-xs", ENTER)}>
      <span className="min-w-0 flex-1 break-words">{notice.text}</span>
      {notice.action && (
        <Button variant="outline" size="sm" onClick={notice.action.run}>
          {notice.action.label}
        </Button>
      )}
      <Button variant="ghost" size="icon-sm" aria-label="Dismiss" onClick={onClose}>
        <Icon icon={Cancel01Icon} className="size-3" />
      </Button>
    </div>
  )
}

/** "How to remove": exactly what and where, copy buttons, safe manual steps. Sentinel changes nothing. */
export function RemovalDialog({ subject, onClose }: { subject: Subject; onClose: () => void }) {
  const plan = useMemo(() => removalPlan(subject), [subject])
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[85vh] overflow-auto sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>How to remove this yourself</DialogTitle>
          <DialogDescription>{REMOVAL_STATEMENT}</DialogDescription>
        </DialogHeader>
        {plan.found.length === 0 ? (
          <p className="text-xs">
            This investigation does not name a file, registry entry, service or task that Sentinel could point you to. Collect more evidence first (for example
            analyse the file or run the Autoruns scan), then ask again.
          </p>
        ) : (
          <>
            <section aria-label="What and where" className="grid gap-1.5">
              <h3 className="text-xs font-medium">What and where</h3>
              <ul className="grid gap-1.5">
                {plan.found.map((f, i) => (
                  <li key={i} className="flex items-center gap-2 rounded-md border px-2 py-1.5">
                    <span className="w-24 shrink-0 text-[11px] text-muted-foreground">{f.label}</span>
                    <span className="min-w-0 flex-1 font-mono text-[11px] break-all">{f.value}</span>
                    <CopyButton value={f.value} label={`Copy ${f.label.toLowerCase()}`} />
                  </li>
                ))}
              </ul>
            </section>
            <section aria-label="Safe steps" className="grid gap-2">
              <h3 className="text-xs font-medium">Safe steps, in this order</h3>
              <p className="text-[11px] text-muted-foreground">
                First make sure this is not something you installed on purpose. If in doubt, do nothing: a program that only looks unusual is not necessarily
                harmful, and removing a needed one can stop software from working.
              </p>
              <ol className="grid gap-2">
                {plan.steps.map((st, i) => (
                  <li key={i} className="rounded-md border px-2.5 py-2">
                    <div className="text-xs font-medium">
                      {i + 1}. {st.title}
                    </div>
                    <p className="mt-0.5 text-[11px] break-words text-muted-foreground">{st.body}</p>
                    {st.copy && (
                      <div className="mt-1.5 flex items-start gap-2">
                        <code className="min-w-0 flex-1 rounded bg-muted px-1.5 py-1 font-mono text-[11px] break-all">{st.copy}</code>
                        <CopyButton value={st.copy} label="Copy command" />
                      </div>
                    )}
                  </li>
                ))}
              </ol>
            </section>
          </>
        )}
        <div className="flex justify-end">
          <Button variant="outline" onClick={onClose}>
            Close
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}
