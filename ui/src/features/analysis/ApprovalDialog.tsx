import { useState, type ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Spinner } from "@/components/ui/spinner"
import { userConfirmed, type UserConfirmation } from "@/lib/v1/approvals"
import { toV1Error, type V1Error } from "@/lib/v1/errors"
import { ErrorNotice } from "@/features/shared/kit"

/**
 * Explicit confirmation step for an approval-gated action. Nothing is requested from the server until the
 * user ticks the acknowledgement and presses the confirm button; `onConfirm` receives the confirmation
 * token that `issueApproval` / `acceptProposal` / `rollbackException` require.
 */
export function ApprovalDialog({
  open,
  onOpenChange,
  title,
  description,
  acknowledge,
  confirmLabel,
  destructive,
  children,
  onConfirm,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  title: string
  description: ReactNode
  /** Checkbox text the user must tick, e.g. "I reviewed exactly what will be sent". */
  acknowledge: string
  confirmLabel: string
  destructive?: boolean
  children?: ReactNode
  onConfirm: (c: UserConfirmation) => Promise<void>
}) {
  const [ack, setAck] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<V1Error | null>(null)
  const close = (o: boolean) => {
    if (busy) return
    if (!o) {
      setAck(false)
      setError(null)
    }
    onOpenChange(o)
  }
  const confirm = async () => {
    setBusy(true)
    setError(null)
    try {
      await onConfirm(userConfirmed())
      setAck(false)
      onOpenChange(false)
    } catch (e) {
      setError(toV1Error(e))
    } finally {
      setBusy(false)
    }
  }
  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent className="max-h-[90vh] overflow-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        {children}
        <label className="flex items-start gap-2 text-xs">
          <Checkbox checked={ack} onCheckedChange={(v) => setAck(v === true)} disabled={busy} className="mt-0.5" />
          <span>{acknowledge}</span>
        </label>
        {error && <ErrorNotice error={error} />}
        <DialogFooter>
          <Button type="button" variant="outline" disabled={busy} onClick={() => close(false)}>
            Cancel
          </Button>
          <Button type="button" variant={destructive ? "destructive" : "default"} disabled={!ack || busy} onClick={confirm}>
            {busy && <Spinner className="size-3.5" />}
            {confirmLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
