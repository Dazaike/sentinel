import { useState, type ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { ApprovalDialog } from "@/features/analysis/ApprovalDialog"
import { ErrorNotice, JsonText } from "@/features/shared/kit"
import { useAction } from "@/features/shared/useV1"
import { issueApproval, serverApprovalDraft, type UserConfirmation } from "@/lib/v1/approvals"
import type { Approval, ApprovalRequest } from "@/lib/v1/types"

/**
 * An approval-gated history action. Clicking asks the server which approval it needs (its `approval_request`); the
 * dialog shows that request verbatim, and only the confirm handler issues it and performs the action.
 */
export function ServerApprovalButton({
  label,
  request,
  title,
  description,
  acknowledge,
  confirmLabel,
  destructive,
  disabled,
  preview,
  perform,
}: {
  label: ReactNode
  request: () => Promise<ApprovalRequest>
  title: string
  description: ReactNode
  acknowledge: string
  confirmLabel: string
  destructive?: boolean
  disabled?: boolean
  preview?: (r: ApprovalRequest) => ReactNode
  perform: (r: ApprovalRequest, approval: Approval, c: UserConfirmation) => Promise<void>
}) {
  const [req, setReq] = useState<ApprovalRequest | null>(null)
  const act = useAction()
  return (
    <>
      <Button
        variant={destructive ? "destructive" : "outline"}
        size="sm"
        disabled={disabled || act.busy}
        onClick={() =>
          act.run(async () => {
            setReq(await request())
          })
        }
      >
        {act.busy && <Spinner className="size-3.5" />}
        {label}
      </Button>
      {act.error && <ErrorNotice error={act.error} />}
      {req && (
        <ApprovalDialog
          open
          onOpenChange={(o) => !o && setReq(null)}
          title={title}
          description={description}
          acknowledge={acknowledge}
          confirmLabel={confirmLabel}
          destructive={destructive}
          onConfirm={async (c) => {
            const approval = await issueApproval(serverApprovalDraft(req), c)
            await perform(req, approval, c)
          }}
        >
          {preview?.(req)}
          <div>
            <div className="mb-1 text-[11px] text-muted-foreground">Approval request prepared by Sentinel (sent exactly as shown)</div>
            <JsonText value={req} />
          </div>
        </ApprovalDialog>
      )}
    </>
  )
}
