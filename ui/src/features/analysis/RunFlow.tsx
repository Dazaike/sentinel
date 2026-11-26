import { useState, type ReactNode } from "react"
import { AiBrain01Icon, CloudIcon, ComputerIcon, PlayIcon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Spinner } from "@/components/ui/spinner"
import { Icon } from "@/components/common"
import { getAnalysis, type Budget } from "@/lib/v1/api"
import { cloudApprovalDraft, issueApproval, needsApproval, type UserConfirmation } from "@/lib/v1/approvals"
import { V1Error } from "@/lib/v1/errors"
import { addUsage, formatCost, formatSeconds, formatTokens, LOCALITY_LABEL, NO_SPEND, REASONING_LABEL, withinBudget, type Spend } from "@/lib/v1/present"
import type { Analysis, Approval, Estimate, Job } from "@/lib/v1/types"
import { DL, ErrorNotice, Field, JsonText, LocalityTag, Muted } from "@/features/shared/kit"
import { useAction } from "@/features/shared/useV1"
import { ApprovalDialog } from "./ApprovalDialog"
import { JobProgress, type JobOutcome } from "./JobProgress"
import { TransferPreviewView } from "./views"

/** Estimates older than this must be recomputed before running (evidence or prices may have changed). */
const ESTIMATE_TTL_MS = 5 * 60_000

function parseBudget(tokens: string, cost: string): Budget | string {
  const b: Budget = {}
  if (tokens.trim()) {
    const n = Number(tokens)
    if (!Number.isInteger(n) || n <= 0) return "Token budget must be a positive whole number."
    b.max_tokens = n
  }
  if (cost.trim()) {
    const n = Number(cost)
    if (!Number.isFinite(n) || n <= 0) return "Cost budget must be a positive number."
    b.max_cost = n
  }
  return b
}

export function EstimateView({ e }: { e: Estimate }) {
  const r = e.reasoning
  return (
    <DL
      rows={[
        [
          "Where it runs",
          <span key="l" className="inline-flex items-center gap-1.5">
            <Icon icon={e.locality === "local" ? ComputerIcon : CloudIcon} className="size-3.5" />
            {LOCALITY_LABEL[e.locality]}
          </span>,
        ],
        ["Reasoning", r.level === "off" ? "Off" : `${REASONING_LABEL[r.level]} · adds up to ${formatTokens(r.allowance_tokens)} output tokens for thinking (still capped by the model's output limit)`],
        ["Tokens", `${formatTokens(e.input_tokens)} in · ${formatTokens(e.output_tokens)} out per attempt (estimate)`],
        ...(e.worst_case_tokens !== null ? [["Worst case", `${formatTokens(e.worst_case_tokens)} tokens over ${e.max_attempts ?? "?"} attempts`] as [string, ReactNode]] : []),
        ["Cost", e.price_known ? `${formatCost(e.cost, true, e.currency)}${e.worst_case_cost !== null ? ` (worst case ${formatCost(e.worst_case_cost, true, e.currency)})` : ""}` : "unknown (no price configured for this model)"],
        ["Time", e.seconds === null ? `unknown${e.seconds_basis ? ` (${e.seconds_basis})` : ""}` : formatSeconds(e.seconds)],
        ["Cache", e.cache.hit ? "cached result for this exact evidence and settings: nothing is sent" : "no cached result"],
        ["Approval", needsApproval(e) ? `required (${e.approval_action ?? "ai.cloud_transfer"})` : "not required"],
      ]}
    />
  )
}

interface Estimated {
  e: Estimate
  key: string
  at: number
}

export interface RunFlowProps {
  /** Changes whenever an input that the estimate (and an approval) depends on changes. */
  formKey: string
  canEstimate: boolean
  title: string
  /** Shown in the approval dialog, e.g. "Cloud fixture · api.cloud.test". */
  destination: string
  estimate: (budget: Budget) => Promise<Estimate>
  /** Must take approval-gated parameters from `approval_request` (see lib/v1/approvals `*Body`). */
  submit: (e: Estimate, approval: Approval | null, budget: Budget) => Promise<{ job: Job }>
  onDone?: (o: JobOutcome, analyses: Analysis[]) => void
  extraEstimate?: (e: Estimate) => ReactNode
  disabled?: boolean
}

/**
 * Estimate → (local: run | cloud: exact preview + explicit approval → run) → followed job → retry only through a
 * fresh estimate that fits the remaining budget. `Run` estimates first when there is no current valid estimate, then
 * starts local runs immediately and opens the review-and-approve dialog for cloud runs. Never sends anything without a
 * click; never sends to a cloud provider without the approval; never falls back to another provider.
 */
export function RunFlow({ formKey, canEstimate, title, destination, estimate, submit, onDone, extraEstimate, disabled }: RunFlowProps) {
  const [budgetTokens, setBudgetTokens] = useState("")
  const [budgetCost, setBudgetCost] = useState("")
  const [est, setEst] = useState<Estimated | null>(null)
  const [approvalOpen, setApprovalOpen] = useState(false)
  const [job, setJob] = useState<Job | null>(null)
  const [outcome, setOutcome] = useState<JobOutcome | null>(null)
  const [spent, setSpent] = useState<Spend>(NO_SPEND)
  const action = useAction()

  const budget = parseBudget(budgetTokens, budgetCost)
  const key = `${formKey}|${budgetTokens}|${budgetCost}`
  const current = est && est.key === key ? est : null
  const running = job !== null && outcome === null
  const limitsSet = budgetTokens.trim() !== "" || budgetCost.trim() !== ""

  /** Why this estimate cannot be run right now (provider, server budget check, missing approval data, local budget). */
  const blockedFor = (e: Estimate): string | null => {
    if (!e.available) return e.unavailable_reason ?? "This provider cannot be used right now."
    if (e.budget && !e.budget.ok) return `Budget check failed: ${e.budget.reason ?? "budget exceeded"}.`
    if (needsApproval(e) && !e.approval_request) return "The server did not prepare an approval request, so this cloud transfer cannot be sent."
    if (needsApproval(e) && !e.transfer_preview) return "The server did not provide a transfer preview, so this cloud transfer cannot be sent."
    const fit = typeof budget === "string" ? null : withinBudget(budget, spent, e)
    return fit && !fit.ok ? fit.reason : null
  }
  const blocked = current ? blockedFor(current.e) : null

  const resetRun = () => {
    setOutcome(null)
    setJob(null)
  }

  const fetchEstimate = async (): Promise<Estimated | null> => {
    if (typeof budget === "string") return null
    resetRun()
    const fresh = { e: await estimate(budget), key, at: Date.now() }
    setEst(fresh)
    return fresh
  }

  const runEstimate = () => action.run(async () => void (await fetchEstimate()))

  const start = async (e: Estimate, approval: Approval | null) => {
    const r = await submit(e, approval, typeof budget === "string" ? {} : budget)
    setOutcome(null)
    setJob(r.job)
  }

  /** Estimate when there is no current valid estimate; then local -> start, cloud -> review-and-approve dialog. */
  const run = () =>
    action.run(async () => {
      if (typeof budget === "string") return
      let cur: Estimated | null = current && Date.now() - current.at <= ESTIMATE_TTL_MS ? current : null
      if (!cur) cur = await fetchEstimate()
      if (!cur || blockedFor(cur.e)) return
      if (needsApproval(cur.e)) {
        setApprovalOpen(true)
        return
      }
      await start(cur.e, null)
    })

  const confirmCloud = async (c: UserConfirmation) => {
    if (!current) throw new V1Error("approval_boundary", "Estimate again before sending.")
    if (Date.now() - current.at > ESTIMATE_TTL_MS) throw new V1Error("approval_boundary", "The estimate is more than 5 minutes old. Close this dialog and press Run again.")
    const approval = await issueApproval(cloudApprovalDraft(current.e), c)
    await start(current.e, approval)
  }

  const done = async (o: JobOutcome) => {
    setOutcome(o)
    const analyses: Analysis[] = []
    let s = spent
    for (const ref of o.view.resultRefs.filter((r) => r.kind === "analysis")) {
      try {
        const a = await getAnalysis(ref.id)
        analyses.push(a)
        s = addUsage(s, a.usage)
      } catch {
        s = { ...s, costUnknown: true }
      }
    }
    // A run that ended without any analysis may still have used the provider: count the estimate, cost unknown.
    if (!analyses.length && current && o.view.state !== "cancelled")
      s = { cost: s.cost, costUnknown: s.costUnknown || current.e.locality !== "local", tokens: s.tokens + (current.e.input_tokens ?? 0) + (current.e.output_tokens ?? 0) }
    setSpent(s)
    onDone?.(o, analyses)
  }

  const cloud = !!current && needsApproval(current.e)
  const runLabel = current && !running ? (cloud ? "Review and send…" : current.e.cache.hit ? "Use cached result" : "Run") : "Run"
  const idle = !canEstimate || disabled || action.busy || running || typeof budget === "string"

  return (
    <div className="grid gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="outline" disabled={idle} onClick={() => void runEstimate()}>
          {action.busy && !current ? <Spinner className="size-3.5" /> : <Icon icon={AiBrain01Icon} className="size-3.5" />}
          Estimate
        </Button>
        <Button disabled={idle || !!blocked} onClick={() => void run()}>
          {action.busy ? <Spinner className="size-3.5" /> : <Icon icon={cloud ? CloudIcon : PlayIcon} className="size-3.5" />}
          {runLabel}
        </Button>
        <span className="text-[11px] text-muted-foreground">Estimate shows the cost first. Run estimates if needed, then runs on this PC or asks you to review before anything is sent to the cloud.</span>
      </div>
      <details className="text-xs">
        <summary className="cursor-pointer text-muted-foreground">Advanced: limits{limitsSet ? " (set)" : ""}</summary>
        <div className="mt-2 flex flex-wrap items-end gap-3 motion-safe:animate-in motion-safe:fade-in-0 motion-safe:duration-200">
          <Field label="Token budget" hint="Total across runs here">
            {(id) => <Input id={id} inputMode="numeric" className="w-28 font-mono" value={budgetTokens} onChange={(e) => setBudgetTokens(e.target.value)} placeholder="none" disabled={running} />}
          </Field>
          <Field label="Cost budget (USD)" hint="Total across runs here">
            {(id) => <Input id={id} inputMode="decimal" className="w-28 font-mono" value={budgetCost} onChange={(e) => setBudgetCost(e.target.value)} placeholder="none" disabled={running} />}
          </Field>
        </div>
      </details>
      {typeof budget === "string" && <p className="text-xs text-high">{budget}</p>}
      {est && !current && <Muted>The settings changed since the last estimate. Press Estimate or Run to refresh it.</Muted>}
      {current && !running && (
        <div className="rounded-lg border px-3 py-2.5 motion-safe:animate-in motion-safe:fade-in-0 motion-safe:slide-in-from-bottom-1 motion-safe:duration-200">
          <div className="flex items-center gap-2 text-xs font-medium">
            Estimate <LocalityTag locality={current.e.locality} />
          </div>
          <EstimateView e={current.e} />
          {extraEstimate?.(current.e)}
          {current.e.unavailable_fields.length > 0 && (
            <p className="text-[11px] text-muted-foreground">Not in the evidence (the model is told these are unknown): {current.e.unavailable_fields.join(", ")}</p>
          )}
          {current.e.transfer_preview && (
            <details open={current.e.locality !== "local"} className="mt-2">
              <summary className="cursor-pointer text-xs text-muted-foreground">
                {current.e.transfer_preview.redacted ? "Exact redacted text that would be sent" : "What the local model receives (not redacted: it stays on this PC)"}
              </summary>
              <div className="mt-2">
                <TransferPreviewView preview={current.e.transfer_preview} />
              </div>
            </details>
          )}
          {blocked && <p className="mt-2 text-xs text-med">{blocked}</p>}
        </div>
      )}
      {action.error && <ErrorNotice error={action.error} />}
      {job && <JobProgress key={job.id} job={job} title={title} onDone={done} />}
      {outcome && outcome.view.state !== "completed" && (
        <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
          {outcome.view.state === "cancelled" ? "The run was cancelled." : outcome.view.state === "partial" ? "The run finished partially." : "The run did not complete."}
          <Button variant="outline" size="sm" disabled={action.busy} onClick={() => void runEstimate()}>
            Estimate again to retry
          </Button>
          <span>Retrying needs a fresh estimate{current && needsApproval(current.e) ? " and a new approval" : ""} and must fit the remaining budget.</span>
        </div>
      )}
      {(spent.tokens > 0 || spent.costUnknown) && (
        <Muted>
          Used here this session: {formatTokens(spent.tokens)} tokens · cost {spent.costUnknown ? "unknown" : formatCost(spent.cost, true)}
        </Muted>
      )}
      {current?.e.approval_request && (
        <ApprovalDialog
          open={approvalOpen}
          onOpenChange={setApprovalOpen}
          title={`Send to ${destination}?`}
          description="This sends the redacted text below to a cloud provider. The approval is single-use, expires in a few minutes and is bound to exactly this payload, provider, model, reasoning level and budget."
          acknowledge="I reviewed exactly what will be sent and accept the estimated cost."
          confirmLabel="Approve and send"
          onConfirm={confirmCloud}
        >
          <EstimateView e={current.e} />
          {extraEstimate?.(current.e)}
          {current.e.transfer_preview && <TransferPreviewView preview={current.e.transfer_preview} />}
          <details>
            <summary className="cursor-pointer text-[11px] text-muted-foreground">Approval request (sent to Sentinel exactly as shown)</summary>
            <JsonText value={current.e.approval_request} className="mt-1" />
          </details>
        </ApprovalDialog>
      )}
    </div>
  )
}
