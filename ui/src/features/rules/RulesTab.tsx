import { useState, type ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { ToggleLabel } from "@/components/common"
import { ApprovalDialog } from "@/features/analysis/ApprovalDialog"
import { ProposalSummary } from "@/features/analysis/views"
import { proposalExpired } from "@/features/investigations/evidence"
import { CopyValue, DL, ErrorNotice, H3, JsonText, Loading, Muted, Tag, Unavailable } from "@/features/shared/kit"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { listProposals, listRuleExceptions, previewProposal, rejectProposal, submitProposal } from "@/lib/v1/api"
import { acceptProposal, ApprovalBoundaryError, draftAcceptApproval, draftRollbackApproval, issueApproval, rollbackException, type UserConfirmation } from "@/lib/v1/approvals"
import { analysisResult, proposal as proposalCheck, type Analysis, type PreviewExample, type ProposalRecord, type ProposalStatus, type RuleException, type RulePreview, type RuleSemantics } from "@/lib/v1/types"
import { InvalidResponseError, parse } from "@/lib/v1/validate"

const STATUS_TONE: Partial<Record<ProposalStatus, "ok" | "med" | "high" | "info">> = {
  accepted: "ok",
  previewed: "info",
  expired: "med",
  rolled_back: "med",
  unsupported: "high",
}

const previewExpired = (p: Pick<RulePreview, "expires_at">) => Date.parse(p.expires_at) <= Date.now()

function SemanticsView({ s }: { s: RuleSemantics }) {
  return (
    <div className="flex flex-col gap-2 md:flex-row">
      {(["before", "after"] as const).map((k) => (
        <div key={k} className="min-w-0 flex-1">
          <div className="mb-1 text-[11px] text-muted-foreground">{k === "before" ? "Before" : "After"}</div>
          <p className="rounded-md border bg-panel px-2.5 py-2 text-xs break-words whitespace-pre-wrap">{s[k]}</p>
        </div>
      ))}
    </div>
  )
}

function ExampleTable({ rows, title }: { rows: PreviewExample[]; title: string }) {
  if (!rows.length) return null
  return (
    <details>
      <summary className="cursor-pointer text-[11px] text-muted-foreground">
        {title} ({rows.length})
      </summary>
      <table className="mt-1 w-full table-fixed text-left text-[11px]">
        <thead className="text-muted-foreground">
          <tr>
            <th className="w-20 font-normal">Phase</th>
            <th className="font-normal">Item</th>
            <th className="w-28 font-normal">Status</th>
            <th className="font-normal">Effect / reason</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i} className="align-top">
              <td>{r.phase}</td>
              <td className="break-all">
                {r.label}
                {r.path && <div className="font-mono text-muted-foreground">{r.path}</div>}
              </td>
              <td>{r.status.replace("_", " ")}</td>
              <td className="break-words">{r.effect ?? r.reason ?? ""}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </details>
  )
}

function PreviewView({ p }: { p: RulePreview }) {
  const a = p.affected
  return (
    <div className="grid gap-2">
      <DL
        rows={[
          ["Would change", `${a.current} current and ${a.historical} stored findings`],
          ["Already excluded", `${a.already_excluded.current} current · ${a.already_excluded.historical} stored (a user exclusion takes precedence)`],
          ["Unverifiable", `${a.unverifiable.current} current · ${a.unverifiable.historical} stored (no hashable file now)`],
          ["Not matching", `${a.not_matching.current} current · ${a.not_matching.historical} stored`],
          ["Rule revision", <CopyValue key="r" value={p.rule_revision} />],
          ["Preview expires", fmtTime(p.expires_at)],
        ]}
      />
      <SemanticsView s={p.semantics} />
      <ExampleTable rows={a.examples} title="Affected findings" />
      <ExampleTable rows={a.unverifiable_examples} title="Unverifiable findings" />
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

/** The stored proposal: ledger Proposal when valid, otherwise shown as raw data (e.g. unsupported predicates). */
function StoredProposal({ value }: { value: unknown }) {
  let p = null
  try {
    p = parse(proposalCheck, value, "$.proposal")
  } catch (e) {
    if (!(e instanceof InvalidResponseError)) throw e
  }
  return p ? <ProposalSummary p={p} /> : <JsonText value={value} max={4000} />
}

function ProposalCard({ rec, onChanged }: { rec: ProposalRecord; onChanged: () => void }) {
  const [preview, setPreview] = useState<RulePreview | null>(null)
  const [acceptOpen, setAcceptOpen] = useState(false)
  const [rejecting, setRejecting] = useState(false)
  const [reason, setReason] = useState("")
  const act = useAction()
  const expired = proposalExpired(rec)
  const awaiting = rec.status === "pending" || rec.status === "previewed"
  // Unsupported proposals (new/refined detection predicates) can never be applied: reject is the only action.
  const canPreview = awaiting && !expired && rec.validation.ok
  const canReject = (awaiting && !expired) || rec.status === "unsupported"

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

  const v = rec.verification
  return (
    <article aria-label={`Rule proposal ${rec.id}`} className="rounded-lg border px-3 py-2.5">
      <header className="flex flex-wrap items-center gap-2">
        <Tag tone={STATUS_TONE[rec.status]}>{expired && awaiting ? "expired" : rec.status.replace("_", " ")}</Tag>
        <span className="font-mono text-[11px] text-muted-foreground">{rec.id}</span>
        {rec.source && <span className="text-[11px] text-muted-foreground">from {rec.source.kind === "model" ? "an AI analysis" : "a person"}</span>}
        <span className="flex-1" />
        <span className="text-[11px] text-muted-foreground">
          created {fmtTime(rec.created_at)}
          {rec.expires_at && awaiting && ` · expires ${fmtTime(rec.expires_at)}`}
        </span>
      </header>
      <StoredProposal value={rec.proposal} />
      {rec.rule && (
        <DL
          rows={[
            ["Rule", `${rec.rule.id} (${rec.rule.severity}) ${rec.rule.description}`],
            ...(rec.rule.identity ? [["Identity", rec.rule.identity] as [string, ReactNode]] : []),
            ...(!rec.rule.exceptable ? [["Exceptable", `no: ${rec.rule.not_exceptable_reason ?? "not allowed"}`] as [string, ReactNode]] : []),
          ]}
        />
      )}
      <p className={v.verified ? "text-xs text-ok" : "text-xs text-med"}>
        {v.verified
          ? `File identity verified${v.method ? ` via ${v.method}` : ""}${v.label ? ` (${v.label})` : ""}${v.at ? ` at ${fmtTime(v.at)}` : ""}.`
          : "File identity not verified."}
      </p>
      {rec.semantics && !preview && <SemanticsView s={rec.semantics} />}
      {!rec.validation.ok && (
        <div className="mt-1 text-xs text-high">
          {rec.status === "unsupported" ? "This proposal can never be applied:" : "Rejected by validation:"}
          <ul className="list-disc pl-4">
            {rec.validation.errors.map((e, i) => (
              <li key={i}>
                <span className="font-mono">{e.code}</span> {e.message}
              </li>
            ))}
          </ul>
        </div>
      )}
      {rec.decision && (
        <p className="text-[11px] text-muted-foreground">
          Decided {fmtTime(rec.decision.decided_at)}
          {rec.decision.reason && `: ${rec.decision.reason}`}
        </p>
      )}
      {rec.limitations.map((l, i) => (
        <p key={i} className="text-[11px] text-muted-foreground">
          {l}
        </p>
      ))}
      {preview && <PreviewView p={preview} />}
      {(canPreview || canReject) && (
        <div className="mt-2 flex flex-wrap items-center gap-2">
          {canPreview && (
            <>
              <Button variant="outline" size="sm" disabled={act.busy} onClick={doPreview}>
                {preview ? "Preview again" : "Preview effect"}
              </Button>
              <Button size="sm" disabled={!preview || act.busy} onClick={() => setAcceptOpen(true)} title={preview ? undefined : "Preview the effect first"}>
                Accept…
              </Button>
            </>
          )}
          {canReject && (
            <Button variant="outline" size="sm" disabled={act.busy} onClick={() => setRejecting((x) => !x)}>
              Reject…
            </Button>
          )}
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
          <StoredProposal value={rec.proposal} />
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
    <li className="grid gap-1 rounded-md border px-2.5 py-2 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <Tag tone={active ? "ok" : undefined}>{x.status.replace("_", " ")}</Tag>
        {active && !x.effective && <Tag tone="med">not in effect</Tag>}
        <span className="font-medium">{x.rule?.description ?? x.rule_id}</span>
        <span className="text-muted-foreground">
          {x.type === "severity_adjustment" ? `severity ${x.baseline_severity} → ${x.new_severity}` : `suppresses ${x.baseline_severity ?? ""} flag`}
        </span>
        <span className="flex-1" />
        {active && (
          <Button variant="outline" size="sm" onClick={() => setOpen(true)}>
            Roll back…
          </Button>
        )}
      </div>
      <DL
        rows={[
          ["SHA-256", <CopyValue key="h" value={x.match.sha256} />],
          ...(x.match.path ? [["Path", <CopyValue key="p" value={x.match.path} />] as [string, ReactNode]] : []),
          ...(x.match.signer ? [["Signer", <CopyValue key="s" value={x.match.signer} mono={false} />] as [string, ReactNode]] : []),
          ["Created", fmtTime(x.created_at)],
          ["Expires", fmtTime(x.expires_at)],
          ...(x.ended_at ? [["Ended", `${fmtTime(x.ended_at)} (${x.end_reason ?? "?"})`] as [string, ReactNode]] : []),
          ["Id", <CopyValue key="i" value={x.id} />],
        ]}
      />
      {x.limitations.length > 0 && <p className="text-[11px] text-muted-foreground">{x.limitations.join(" ")}</p>}
      <ApprovalDialog
        open={open}
        onOpenChange={setOpen}
        title="Roll back this rule exception?"
        description="Findings it suppressed are graded by the original rules again. A rollback cannot be undone; re-allowing needs a new proposal, preview and approval."
        acknowledge="Roll back this exception."
        confirmLabel="Approve and roll back"
        destructive
        onConfirm={rollback}
      />
    </li>
  )
}

/**
 * Rule proposals linked to this investigation (server filter `investigation_id`; optionally all), with preview →
 * explicit accept. A model-suggested proposal is only submitted when the user presses "Submit for review";
 * nothing is submitted, previewed or accepted on opening this tab or on receiving a model answer.
 */
export function RulesTab({ investigationId, evidenceIds, analyses }: { investigationId: string; evidenceIds: Set<string>; analyses: Analysis[] }) {
  const [all, setAll] = useState(false)
  const proposals = useV1Query(`rule-proposals:${all ? "" : investigationId}`, (signal) =>
    listProposals({ limit: 200, investigation_id: all ? undefined : investigationId }, { signal }),
  )
  const exceptions = useV1Query("rule-exceptions", (signal) => listRuleExceptions({ limit: 200 }, { signal }))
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
  const suggested = analyses
    .filter((a) => a.kind === "ai.explain")
    .map((a) => ({ a, r: analysisResult(a) }))
    .find((x) => x.r.kind === "verdict" && x.r.value.proposal)
  const suggestion = suggested && suggested.r.kind === "verdict" ? suggested.r.value.proposal : null
  const alreadySubmitted = !!suggested && (proposals.data?.items ?? []).some((p) => p.source?.analysis_id === suggested.a.id)
  const items = proposals.data?.items ?? []
  return (
    <div className="grid gap-3">
      {suggested && suggestion && (
        <section aria-label="Model suggestion" className="rounded-lg border border-dashed px-3 py-2.5">
          <div className="text-xs font-medium">Suggested by the AI analysis</div>
          <p className="text-[11px] text-muted-foreground">Submitting only asks Sentinel to validate it. You still preview and accept it explicitly.</p>
          <ProposalSummary p={suggestion} />
          {suggestion.evidence_refs.some((r) => !evidenceIds.has(r)) && <p className="text-[11px] text-high">It cites evidence that is not part of this investigation.</p>}
          <Button
            variant="outline"
            size="sm"
            disabled={submit.busy || alreadySubmitted}
            onClick={() =>
              submit.run(async () => {
                await submitProposal(suggestion, { kind: "model", analysis_id: suggested.a.id }, investigationId)
                proposals.reload()
              })
            }
          >
            {alreadySubmitted ? "Already submitted" : "Submit for review"}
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
      <H3>Rule exceptions</H3>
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
