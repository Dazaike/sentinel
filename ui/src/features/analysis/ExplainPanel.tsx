import { useState } from "react"
import { AiBrain01Icon, CloudIcon, ComputerIcon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Spinner } from "@/components/ui/spinner"
import { Icon, ToggleLabel } from "@/components/common"
import { estimateAnalysis, explain, getAnalysis, listProviders } from "@/lib/v1/api"
import { draftExplainApproval, explainBody, issueApproval, needsApproval, type UserConfirmation } from "@/lib/v1/approvals"
import { V1Error } from "@/lib/v1/errors"
import { addUsage, formatCost, formatSeconds, formatTokens, LOCALITY_LABEL, NO_SPEND, withinBudget, type Budget, type Spend } from "@/lib/v1/present"
import type { Approval, Estimate, Job } from "@/lib/v1/types"
import { DL, ErrorNotice, Field, Loading, LocalityTag, Muted, nativeSelectClass, Unavailable } from "@/features/shared/kit"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { ApprovalDialog } from "./ApprovalDialog"
import { JobProgress, type JobOutcome } from "./JobProgress"
import { TransferPreviewView } from "./views"

/** Estimates older than this must be recomputed before running (evidence or prices may have changed). */
const ESTIMATE_TTL_MS = 5 * 60_000

interface Estimated {
  e: Estimate
  key: string
  at: number
}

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
  return (
    <DL
      rows={[
        [
          "Where it runs",
          <span key="l" className="inline-flex items-center gap-1.5">
            <Icon icon={e.locality === "cloud" ? CloudIcon : ComputerIcon} className="size-3.5" />
            {LOCALITY_LABEL[e.locality]}
          </span>,
        ],
        ["Tokens", `${formatTokens(e.input_tokens)} in · ${formatTokens(e.output_tokens)} out (estimate)`],
        ["Cost", e.price_known ? formatCost(e.cost, true, e.currency) : "unknown (no price configured for this model)"],
        ["Time", formatSeconds(e.seconds)],
        ["Approval", needsApproval(e) ? `required (${e.approval_action ?? "ai.cloud_transfer"})` : "not required"],
      ]}
    />
  )
}

/**
 * AI second opinion for one investigation: provider choice (local-only by default), estimate, exact transfer
 * preview, explicit approval for cloud, followed job with cancel, retry only within the budget.
 */
export function ExplainPanel({ investigationId, onAnalysis }: { investigationId: string; onAnalysis: (analysisId: string) => void }) {
  const providers = useV1Query("providers", (signal) => listProviders({ signal }))
  const [localOnly, setLocalOnly] = useState(true)
  const [providerId, setProviderId] = useState("")
  const [model, setModel] = useState("")
  const [mode, setMode] = useState<"quick" | "deep">("quick")
  const [budgetTokens, setBudgetTokens] = useState("")
  const [budgetCost, setBudgetCost] = useState("")
  const [est, setEst] = useState<Estimated | null>(null)
  const [stale, setStale] = useState<string | null>(null)
  const [approvalOpen, setApprovalOpen] = useState(false)
  const [job, setJob] = useState<Job | null>(null)
  const [outcome, setOutcome] = useState<JobOutcome | null>(null)
  const [spent, setSpent] = useState<Spend>(NO_SPEND)
  const action = useAction()

  if (providers.loading && !providers.data) return <Loading label="Loading AI providers…" />
  if (providers.error) {
    if (providers.error.status === 404 || providers.error.code === "feature_unavailable")
      return <Unavailable title="AI explanations are not available" reason={providers.error.code === "feature_unavailable" ? providers.error.message : "The AI package is not installed in this Sentinel build."} />
    return <ErrorNotice error={providers.error} onRetry={providers.reload} />
  }
  const all = (providers.data?.items ?? []).filter((p) => p.enabled)
  const usable = all.filter((p) => !localOnly || p.locality === "local")
  const provider = usable.find((p) => p.id === providerId) ?? usable[0] ?? null
  const models = provider?.models ?? (provider?.default_model ? [provider.default_model] : [])
  const chosenModel = model && (provider?.models === null || models.includes(model)) ? model : (provider?.default_model ?? models[0] ?? "")
  const formKey = `${provider?.id}|${chosenModel}|${mode}`
  const current = est && est.key === formKey ? est : null
  const budget = parseBudget(budgetTokens, budgetCost)
  const fit = current && typeof budget !== "string" ? withinBudget(budget, spent, current.e) : null
  const running = job !== null && outcome === null

  if (!all.length)
    return (
      <Unavailable
        title="No AI provider configured"
        reason="Add a local model endpoint (or a cloud provider) in Settings → AI providers. Nothing is sent anywhere until you do."
      />
    )

  const reqFor = () => ({ investigation_id: investigationId, provider_id: provider!.id, model: chosenModel, budget: typeof budget === "string" ? {} : budget })

  const runEstimate = () =>
    action.run(async () => {
      setStale(null)
      setOutcome(null)
      setJob(null)
      const r = await estimateAnalysis({ investigation_id: investigationId, provider_id: provider!.id, model: chosenModel, mode })
      setEst({ e: r.estimate, key: formKey, at: Date.now() })
    })

  const isStale = () => {
    if (current && Date.now() - current.at > ESTIMATE_TTL_MS) {
      setEst(null)
      setStale("The estimate is more than 5 minutes old. Estimate again before running.")
      return true
    }
    return false
  }

  const submit = async (approval: Approval | null) => {
    const r = await explain(explainBody(reqFor(), current!.e, approval))
    setOutcome(null)
    setJob(r.job)
  }

  const runLocal = () => {
    if (isStale()) return
    void action.run(() => submit(null))
  }

  const confirmCloud = async (c: UserConfirmation) => {
    if (!current) throw new V1Error("approval_boundary", "Estimate again before sending.")
    const a = await issueApproval(draftExplainApproval(reqFor(), current.e), c)
    await submit(a)
  }

  const onDone = async (o: JobOutcome) => {
    setOutcome(o)
    const refs = o.view.resultRefs.filter((r) => r.kind === "analysis")
    let s = spent
    for (const ref of refs) {
      try {
        const a = await getAnalysis(ref.id)
        s = addUsage(s, a.usage)
      } catch {
        s = { ...s, costUnknown: true }
      }
      onAnalysis(ref.id)
    }
    // A run that ended without a result may still have used the provider: count the estimate, cost unknown.
    if (!refs.length && current && o.view.state !== "cancelled")
      s = { cost: s.cost, costUnknown: s.costUnknown || current.e.locality === "cloud", tokens: s.tokens + (current.e.input_tokens ?? 0) + (current.e.output_tokens ?? 0) }
    setSpent(s)
  }

  return (
    <div className="grid gap-3">
      <div className="flex flex-wrap items-end gap-3">
        <ToggleLabel
          checked={localOnly}
          onChange={(v) => {
            setLocalOnly(v)
            setEst(null)
          }}
        >
          Local models only
        </ToggleLabel>
      </div>
      {!usable.length ? (
        <Muted>No enabled local provider. Turn off “Local models only” to choose a cloud provider, or add a local endpoint in Settings.</Muted>
      ) : (
        <div className="flex flex-wrap items-end gap-3">
          <Field label="Provider">
            {(id) => (
              <select id={id} className={nativeSelectClass} value={provider?.id ?? ""} onChange={(e) => setProviderId(e.target.value)} disabled={running}>
                {usable.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.locality})
                  </option>
                ))}
              </select>
            )}
          </Field>
          <Field label="Model">
            {(id) =>
              provider?.models === null ? (
                <Input id={id} className="w-48 font-mono" value={chosenModel} onChange={(e) => setModel(e.target.value)} disabled={running} autoComplete="off" />
              ) : (
                <select id={id} className={nativeSelectClass} value={chosenModel} onChange={(e) => setModel(e.target.value)} disabled={running}>
                  {models.map((m) => (
                    <option key={m} value={m}>
                      {m}
                    </option>
                  ))}
                </select>
              )
            }
          </Field>
          <Field label="Depth">
            {(id) => (
              <select id={id} className={nativeSelectClass} value={mode} onChange={(e) => setMode(e.target.value as "quick" | "deep")} disabled={running}>
                <option value="quick">Quick</option>
                <option value="deep">Deep</option>
              </select>
            )}
          </Field>
          <Field label="Token budget" hint="Total across runs">
            {(id) => <Input id={id} inputMode="numeric" className="w-28 font-mono" value={budgetTokens} onChange={(e) => setBudgetTokens(e.target.value)} placeholder="none" disabled={running} />}
          </Field>
          <Field label="Cost budget (USD)" hint="Total across runs">
            {(id) => <Input id={id} inputMode="decimal" className="w-28 font-mono" value={budgetCost} onChange={(e) => setBudgetCost(e.target.value)} placeholder="none" disabled={running} />}
          </Field>
          <Button variant="outline" disabled={!provider || !chosenModel || action.busy || running} onClick={runEstimate}>
            {action.busy && !current ? <Spinner className="size-3.5" /> : <Icon icon={AiBrain01Icon} className="size-3.5" />}
            Estimate
          </Button>
        </div>
      )}
      {typeof budget === "string" && <p className="text-xs text-high">{budget}</p>}
      {stale && <p className="text-xs text-med">{stale}</p>}
      {est && !current && <Muted>The settings changed since the last estimate. Estimate again.</Muted>}
      {current && !running && (
        <div className="rounded-lg border px-3 py-2.5">
          <div className="flex items-center gap-2 text-xs font-medium">
            Estimate <LocalityTag locality={current.e.locality} />
          </div>
          <EstimateView e={current.e} />
          {current.e.transfer_preview ? (
            <details open={current.e.locality === "cloud"}>
              <summary className="cursor-pointer text-xs text-muted-foreground">What the model receives (redacted)</summary>
              <div className="mt-2">
                <TransferPreviewView preview={current.e.transfer_preview} />
              </div>
            </details>
          ) : (
            current.e.locality === "cloud" && <p className="text-xs text-high">The server did not provide a transfer preview, so sending to a cloud provider is not offered.</p>
          )}
          {fit && !fit.ok && <p className="mt-2 text-xs text-med">{fit.reason}</p>}
          <div className="mt-3 flex flex-wrap gap-2">
            {needsApproval(current.e) ? (
              <Button disabled={!fit?.ok || !current.e.transfer_preview || action.busy} onClick={() => !isStale() && setApprovalOpen(true)}>
                <Icon icon={CloudIcon} className="size-3.5" />
                Review and send…
              </Button>
            ) : (
              <Button disabled={!fit?.ok || action.busy} onClick={runLocal}>
                {action.busy ? <Spinner className="size-3.5" /> : <Icon icon={ComputerIcon} className="size-3.5" />}
                Run locally
              </Button>
            )}
          </div>
        </div>
      )}
      {action.error && <ErrorNotice error={action.error} />}
      {job && <JobProgress key={job.id} job={job} title="AI explanation" onDone={onDone} />}
      {outcome && outcome.view.state !== "completed" && (
        <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
          {outcome.view.state === "cancelled" ? "The run was cancelled." : "The run did not complete."}
          <Button variant="outline" size="sm" disabled={action.busy} onClick={runEstimate}>
            Estimate again to retry
          </Button>
          <span>Retrying needs a fresh estimate{current?.e.locality === "cloud" ? " and a new approval" : ""} and must fit the remaining budget.</span>
        </div>
      )}
      {(spent.tokens > 0 || spent.costUnknown) && (
        <Muted>
          Used this session: {formatTokens(spent.tokens)} tokens · cost {spent.costUnknown ? "unknown" : formatCost(spent.cost, true)}
        </Muted>
      )}
      {current && (
        <ApprovalDialog
          open={approvalOpen}
          onOpenChange={setApprovalOpen}
          title={`Send to ${provider?.name ?? "cloud provider"}?`}
          description="This sends the redacted text below to a cloud provider. The approval is single-use, expires in a few minutes and covers exactly this payload, model and budget."
          acknowledge="I reviewed exactly what will be sent and accept the estimated cost."
          confirmLabel="Approve and send"
          onConfirm={confirmCloud}
        >
          <DL
            rows={[
              ["Destination", `${provider?.name ?? "?"} · ${provider?.endpoint_host ?? "?"}`],
              ["Model", chosenModel],
              ["Budget", typeof budget === "string" ? budget : [budget.max_tokens && `${formatTokens(budget.max_tokens)} tokens`, budget.max_cost && formatCost(budget.max_cost, true)].filter(Boolean).join(" · ") || "none"],
            ]}
          />
          <EstimateView e={current.e} />
          {current.e.transfer_preview && <TransferPreviewView preview={current.e.transfer_preview} />}
        </ApprovalDialog>
      )}
    </div>
  )
}
