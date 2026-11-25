import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { ToggleLabel } from "@/components/common"
import { ApprovalDialog } from "@/features/analysis/ApprovalDialog"
import { ProposalSummary } from "@/features/analysis/views"
import { CopyValue, DL, ErrorNotice, H3, JsonText, Loading, Muted, Tag, Unavailable } from "@/features/shared/kit"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { listProposals, listRuleExceptions, previewProposal, rejectProposal, submitProposal } from "@/lib/v1/api"
import { acceptProposal, ApprovalBoundaryError, draftAcceptApproval, draftRollbackApproval, issueApproval, rollbackException, type UserConfirmation } from "@/lib/v1/approvals"
import type { Analysis, ProposalRecord, ProposalStatus, RuleException, RulePreview } from "@/lib/v1/types"
import { proposalExpired } from "@/features/investigations/evidence"

const STATUS_TONE: Partial<Record<ProposalStatus, "ok" | "med" | "high" | "info">> = {
  accepted: "ok",
  previewed: "info",
  rejected: undefined,
  expired: "med",
  rolled_back: "med",
  unsupported: "high",
}

const previewExpired = (p: Pick<RulePreview, "expires_at">) => Date.parse(p.expires_at) <= Date.now()

function Semantics({ label, value }: { label: string; value: unknown }) {
  return (
    <div className="min-w-0 flex-1">
      <div className="mb-1 text-[11px] text-muted-foreground">{label}</div>
      {typeof value === "string" ? <p className="rounded-md border bg-panel px-2.5 py-2 text-xs break-words whitespace-pre-wrap">{value}</p> : <JsonText value={value} max={6000} />}
    </div>
  )
}

function PreviewView({ p }: { p: RulePreview }) {
  return (
    <div className="grid gap-2">
      <DL
        rows={[
          ["Affected now", `${p.affected.current} current findings`],
          ["Affected history", `${p.affected.historical} stored findings`],
          ["Rule revision", String(p.rule_revision)],
          ["Preview expires", fmtTime(p.expires_at)],
        ]}
      />
      <div className="flex flex-col gap-2 md:flex-row">
        <Semantics label="Before" value={p.semantics.before} />
        <Semantics label="After" value={p.semantics.after} />
      </div>
      {p.affected.examples.length > 0 && (
        <details>
          <summary className="cursor-pointer text-[11px] text-muted-foreground">Example affected findings ({p.affected.examples.length})</summary>
          <JsonText value={p.affected.examples} max={10000} />
        </details>
      )}
      {p.limitations.length > 0 && (
        <ul className="list-disc pl-4 text-[11px] text-muted-foreground">
          {p.limitations.map((l, i) => (
            <li key={i}>{l}</li>
          ))}
        </ul>
      )}
    </div>
  )
}

function ProposalCard({ rec, onChanged }: { rec: ProposalRecord; onChanged: () => void }) {
  const [preview, setPreview] = useState<RulePreview | null>(null)
  const [acceptOpen, setAcceptOpen] = useState(false)
  const [rejecting, setRejecting] = useState(false)
  const [reason, setReason] = useState("")
  const act = useAction()
  const expired = proposalExpired(rec)
  const open = (rec.status === "pending" || rec.status === "previewed") && !expired && rec.validation.ok

  // The server binds acceptance to this preview id and the proposal/rule revisions; a changed proposal fails there.
  const doPreview = () =>
    act.run(async () => {
      const r = await previewProposal(rec.id)
      setPreview(r.preview)
    })

  const accept = async (c: UserConfirmation) => {
    if (!preview || previewExpired(preview)) {
      setPreview(null)
      throw new ApprovalBoundaryError("The preview expired. Preview again before accepting.")
    }
    const a = await issueApproval(draftAcceptApproval(rec.id, preview.id), c)
    await acceptProposal(rec.id, { previewId: preview.id, approval: a, confirmation: c })
    setPreview(null)
    onChanged()
  }

  const reject = () =>
    act.run(async () => {
      await rejectProposal(rec.id, reason.trim())
      setRejecting(false)
      onChanged()
    })

  return (
    <article aria-label={`Rule proposal ${rec.id}`} className="rounded-lg border px-3 py-2.5">
      <header className="flex flex-wrap items-center gap-2">
        <Tag tone={STATUS_TONE[rec.status]}>{expired && (rec.status === "pending" || rec.status === "previewed") ? "expired" : rec.status.replace("_", " ")}</Tag>
        <span className="font-mono text-[11px] text-muted-foreground">{rec.id}</span>
        <span className="flex-1" />
        <span className="text-[11px] text-muted-foreground">
          created {fmtTime(rec.created_at)}
          {rec.expires_at && ` · expires ${fmtTime(rec.expires_at)}`}
        </span>
      </header>
      <ProposalSummary p={rec.proposal} />
      {!rec.validation.ok && (
        <div className="text-xs text-high">
          Rejected by validation:
          <ul className="list-disc pl-4">
            {rec.validation.errors.map((e, i) => (
              <li key={i}>
                <span className="font-mono">{e.code}</span> {e.message}
              </li>
            ))}
          </ul>
        </div>
      )}
      {preview && <PreviewView p={preview} />}
      {open && (
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" disabled={act.busy} onClick={doPreview}>
            {preview ? "Preview again" : "Preview effect"}
          </Button>
          <Button size="sm" disabled={!preview || act.busy} onClick={() => setAcceptOpen(true)} title={preview ? undefined : "Preview the effect first"}>
            Accept…
          </Button>
          <Button variant="outline" size="sm" disabled={act.busy} onClick={() => setRejecting((v) => !v)}>
            Reject…
          </Button>
        </div>
      )}
      {rejecting && (
        <form
          className="mt-2 flex flex-wrap items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault()
            void reject()
          }}
        >
          <Input aria-label="Reason for rejecting" placeholder="Reason (optional)" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} className="w-72" />
          <Button type="submit" variant="destructive" size="sm" disabled={act.busy}>
            Reject proposal
          </Button>
        </form>
      )}
      {act.error && <ErrorNotice error={act.error} />}
      {preview && (
        <ApprovalDialog
          open={acceptOpen}
          onOpenChange={setAcceptOpen}
          title="Accept this rule change?"
          description="Sentinel will grade matching findings differently from now on. Suppressed findings stay visible and the change can be rolled back. The approval covers exactly this proposal revision, preview and rule revision."
          acknowledge={`I reviewed the preview: ${preview.affected.current} current and ${preview.affected.historical} stored findings change.`}
          confirmLabel="Approve and accept"
          onConfirm={accept}
        >
          <ProposalSummary p={rec.proposal} />
          <PreviewView p={preview} />
        </ApprovalDialog>
      )}
    </article>
  )
}

function ExceptionRow({ x, onChanged }: { x: RuleException; onChanged: () => void }) {
  const [open, setOpen] = useState(false)
  const rollback = async (c: UserConfirmation) => {
    const a = await issueApproval(draftRollbackApproval(x.id), c)
    await rollbackException(x.id, { approval: a, confirmation: c })
    onChanged()
  }
  const active = x.status === "active"
  return (
    <li className="flex flex-wrap items-center gap-2 text-xs">
      <Tag tone={active ? "ok" : undefined}>{x.status.replace("_", " ")}</Tag>
      <CopyValue value={x.id} />
      {x.rule_id && <span className="text-muted-foreground">rule {x.rule_id}</span>}
      {x.expires_at && <span className="text-muted-foreground">expires {fmtTime(x.expires_at)}</span>}
      {active && (
        <Button variant="outline" size="sm" onClick={() => setOpen(true)}>
          Roll back…
        </Button>
      )}
      <ApprovalDialog
        open={open}
        onOpenChange={setOpen}
        title="Roll back this rule exception?"
        description="Findings it suppressed are graded by the original rules again."
        acknowledge="Roll back this exception."
        confirmLabel="Approve and roll back"
        destructive
        onConfirm={rollback}
      />
    </li>
  )
}

/**
 * Rule proposals relevant to this investigation (and optionally all), with preview → explicit accept.
 * A model-suggested proposal is only submitted when the user presses "Submit for review"; nothing is
 * submitted, previewed or accepted on opening this tab or on receiving a model answer.
 */
export function RulesTab({ evidenceIds, analyses }: { evidenceIds: Set<string>; analyses: Analysis[] }) {
  const [all, setAll] = useState(false)
  const proposals = useV1Query("rule-proposals", (signal) => listProposals({ limit: 200 }, { signal }))
  const exceptions = useV1Query("rule-exceptions", (signal) => listRuleExceptions({ signal }))
  const submit = useAction()
  const reload = () => {
    proposals.reload()
    exceptions.reload()
  }
  if (proposals.error && (proposals.error.status === 404 || proposals.error.code === "feature_unavailable"))
    return (
      <Unavailable
        title="Rule proposals are not available"
        reason={proposals.error.code === "feature_unavailable" ? proposals.error.message : "The rules package is not installed in this Sentinel build."}
      />
    )
  const suggested = analyses.find((a) => a.result?.proposal)
  const items = (proposals.data?.items ?? []).filter((p) => all || p.proposal.evidence_refs.some((r) => evidenceIds.has(r)))
  return (
    <div className="grid gap-3">
      {suggested?.result?.proposal && (
        <section aria-label="Model suggestion" className="rounded-lg border border-dashed px-3 py-2.5">
          <div className="text-xs font-medium">Suggested by the AI analysis</div>
          <p className="text-[11px] text-muted-foreground">Submitting only asks Sentinel to validate it. You still preview and accept it explicitly.</p>
          <ProposalSummary p={suggested.result.proposal} />
          <Button
            variant="outline"
            size="sm"
            disabled={submit.busy}
            onClick={() =>
              submit.run(async () => {
                await submitProposal(suggested.result!.proposal!, { kind: "model", analysis_id: suggested.id })
                proposals.reload()
              })
            }
          >
            Submit for review
          </Button>
          {submit.error && <ErrorNotice error={submit.error} />}
        </section>
      )}
      <div className="flex items-center gap-3">
        <H3 className="my-0">Proposals</H3>
        <ToggleLabel checked={all} onChange={setAll}>
          Show proposals from other investigations
        </ToggleLabel>
      </div>
      {proposals.loading && !proposals.data && <Loading />}
      {proposals.error && <ErrorNotice error={proposals.error} onRetry={proposals.reload} />}
      {proposals.data && !items.length && <Muted>No rule proposals{all ? "" : " for this investigation"}.</Muted>}
      {items.map((p) => (
        <ProposalCard key={`${p.id}:${p.revision}:${p.status}`} rec={p} onChanged={reload} />
      ))}
      <H3>Active and past rule exceptions</H3>
      {exceptions.loading && !exceptions.data && <Loading />}
      {exceptions.error && <ErrorNotice error={exceptions.error} onRetry={exceptions.reload} />}
      {exceptions.data && !exceptions.data.items.length && <Muted>No rule exceptions.</Muted>}
      <ul className="grid gap-1.5">
        {exceptions.data?.items.map((x) => (
          <ExceptionRow key={x.id} x={x} onChanged={reload} />
        ))}
      </ul>
    </div>
  )
}
