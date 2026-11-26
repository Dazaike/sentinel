import { useMemo, useRef, useState, type ReactNode } from "react"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { ToggleLabel } from "@/components/common"
import { compareModels, estimateAnalysis, explain, listChat, postChat, replayAi, type Budget, type CompareTarget, type Mode } from "@/lib/v1/api"
import { aiReplayBody, chatBody, compareBody, explainBody } from "@/lib/v1/approvals"
import { formatCost, formatTokens } from "@/lib/v1/present"
import { compareSummary, type AiProvider, type Analysis, type Estimate } from "@/lib/v1/types"
import { InvalidResponseError, parse } from "@/lib/v1/validate"
import { ErrorNotice, Field, Loading, LocalityTag, Muted, nativeSelectClass, textareaClass, Unavailable } from "@/features/shared/kit"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/features/shared/layout"
import { useV1Query, type Query } from "@/features/shared/useV1"
import { listProviders } from "@/lib/v1/api"
import { RunFlow } from "./RunFlow"
import { ChatMessages, CompareView } from "./views"

const MODEL_RE = /^[A-Za-z0-9._:/@+-]{1,200}$/

/** Budget fields that are set (the server normalizes missing ones to null). */
const budgetBody = (b: Budget): Budget | undefined => (b.max_cost !== undefined || b.max_tokens !== undefined ? b : undefined)

function modelsOf(p: AiProvider) {
  return p.models ?? (p.default_model ? [p.default_model] : [])
}

function ModelInput({ provider, value, onChange, disabled, label = "Model" }: { provider: AiProvider; value: string; onChange: (m: string) => void; disabled?: boolean; label?: string }) {
  const models = modelsOf(provider)
  return (
    <Field label={label} hint={provider.models === null ? "Models not discovered yet; type the exact model id." : undefined}>
      {(id) =>
        provider.models === null ? (
          <Input id={id} className="w-48 font-mono" value={value} onChange={(e) => onChange(e.target.value)} disabled={disabled} autoComplete="off" spellCheck={false} />
        ) : (
          <select id={id} className={nativeSelectClass} value={value} onChange={(e) => onChange(e.target.value)} disabled={disabled}>
            {models.map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>
        )
      }
    </Field>
  )
}

/** Provider + model + depth for a single-provider operation (explain, chat). */
function useSinglePick(usable: AiProvider[]) {
  const [providerId, setProviderId] = useState("")
  const [model, setModel] = useState("")
  const [mode, setMode] = useState<Mode>("quick")
  const provider = usable.find((p) => p.id === providerId) ?? usable[0] ?? null
  const models = provider ? modelsOf(provider) : []
  const chosen = model && provider && (provider.models === null || models.includes(model)) ? model : (provider?.default_model ?? models[0] ?? "")
  const valid = !!provider && MODEL_RE.test(chosen)
  const fields = (disabled: boolean) =>
    provider && (
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Provider">
          {(id) => (
            <select id={id} className={nativeSelectClass} value={provider.id} onChange={(e) => setProviderId(e.target.value)} disabled={disabled}>
              {usable.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.locality})
                </option>
              ))}
            </select>
          )}
        </Field>
        <ModelInput provider={provider} value={chosen} onChange={setModel} disabled={disabled} />
        <Field label="Depth">
          {(id) => (
            <select id={id} className={nativeSelectClass} value={mode} onChange={(e) => setMode(e.target.value as Mode)} disabled={disabled}>
              <option value="quick">Quick</option>
              <option value="deep">Deep</option>
            </select>
          )}
        </Field>
      </div>
    )
  return { provider, model: chosen, mode, valid, fields }
}

const destinationOf = (p: AiProvider | null) => (p ? `${p.name} · ${p.endpoint_host ?? "unknown host"}` : "cloud provider")

function ExplainTab({ investigationId, usable, onAnalysis }: { investigationId: string; usable: AiProvider[]; onAnalysis: (id: string) => void }) {
  const pick = useSinglePick(usable)
  if (!pick.provider) return <Muted>No enabled provider matches the current filter.</Muted>
  const p = pick.provider
  return (
    <div className="grid gap-3">
      {pick.fields(false)}
      <RunFlow
        formKey={`explain|${p.id}|${pick.model}|${pick.mode}`}
        canEstimate={pick.valid}
        title="AI explanation"
        destination={destinationOf(p)}
        estimate={async (budget) =>
          (await estimateAnalysis({ investigation_id: investigationId, operation: "explain", provider_id: p.id, model: pick.model, mode: pick.mode, budget: budgetBody(budget) })).estimate
        }
        submit={(e, approval, budget) =>
          explain(explainBody({ investigation_id: investigationId, provider_id: p.id, model: pick.model, mode: pick.mode, budget: budgetBody(budget) }, e, approval))
        }
        onDone={(_, analyses) => analyses.forEach((a) => onAnalysis(a.id))}
      />
    </div>
  )
}

/**
 * AI replay of an investigation (docs/api/history.md "Replay"): the same estimate → (cloud: exact preview + approval)
 * flow as Explain, but submitted to `POST /investigations/:id/replay {mode:"ai", …}` with the approved parameters.
 */
function AiReplayFlow({ investigationId, usable, onReplay }: { investigationId: string; usable: AiProvider[]; onReplay: (replayId: string, done: boolean) => void }) {
  const pick = useSinglePick(usable)
  const last = useRef<string | null>(null)
  if (!pick.provider) return <Muted>No enabled provider matches the current filter.</Muted>
  const p = pick.provider
  return (
    <div className="grid gap-3">
      {pick.fields(false)}
      <RunFlow
        formKey={`replay|${p.id}|${pick.model}|${pick.mode}`}
        canEstimate={pick.valid}
        title="AI replay"
        destination={destinationOf(p)}
        estimate={async (budget) =>
          (await estimateAnalysis({ investigation_id: investigationId, operation: "explain", provider_id: p.id, model: pick.model, mode: pick.mode, budget: budgetBody(budget) })).estimate
        }
        submit={async (e, approval, budget) => {
          const r = await replayAi(investigationId, aiReplayBody({ investigation_id: investigationId, provider_id: p.id, model: pick.model, mode: pick.mode, budget: budgetBody(budget) }, e, approval))
          last.current = r.replay.id
          onReplay(r.replay.id, false)
          return r
        }}
        onDone={() => last.current && onReplay(last.current, true)}
      />
    </div>
  )
}

function ChatTab({ investigationId, usable, onEvidence, known }: { investigationId: string; usable: AiProvider[]; onEvidence: (id: string) => void; known: Set<string> }) {
  const pick = useSinglePick(usable)
  const [message, setMessage] = useState("")
  const chat = useV1Query(`chat:${investigationId}`, (signal) => listChat(investigationId, { limit: 200 }, { signal }))
  const p = pick.provider
  const text = message.trim()
  return (
    <div className="grid gap-3">
      <p className="text-[11px] text-muted-foreground">
        Questions are answered only from this investigation's evidence. Answers cite evidence ids and list what is unknown; they never trigger lookups or
        actions.
      </p>
      {chat.error && <ErrorNotice error={chat.error} onRetry={chat.reload} />}
      {chat.loading && !chat.data && <Loading label="Loading conversation…" />}
      {chat.data && <ChatMessages messages={chat.data.items} onEvidence={onEvidence} known={known} />}
      {!p ? (
        <Muted>No enabled provider matches the current filter.</Muted>
      ) : (
        <>
          <Field label="Question" hint={`${text.length} / 4000 characters`}>
            {(id) => <textarea id={id} className={textareaClass} value={message} maxLength={4000} onChange={(e) => setMessage(e.target.value)} placeholder="e.g. Is the executable signed?" />}
          </Field>
          {pick.fields(false)}
          <RunFlow
            formKey={`chat|${p.id}|${pick.model}|${pick.mode}|${text}`}
            canEstimate={pick.valid && text.length > 0}
            title="AI answer"
            destination={destinationOf(p)}
            estimate={async (budget) =>
              (await estimateAnalysis({ investigation_id: investigationId, operation: "chat", provider_id: p.id, model: pick.model, mode: pick.mode, message: text, budget: budgetBody(budget) }))
                .estimate
            }
            submit={async (e, approval, budget) => {
              const r = await postChat(investigationId, chatBody({ message: text, provider_id: p.id, model: pick.model, mode: pick.mode, budget: budgetBody(budget) }, e, approval))
              chat.reload()
              return r
            }}
            onDone={() => {
              setMessage("")
              chat.reload()
            }}
          />
        </>
      )}
    </div>
  )
}

function CompareTargets({ e }: { e: Estimate }) {
  if (!e.targets.length) return null
  return (
    <table className="my-2 w-full text-left text-xs">
      <thead className="text-[11px] text-muted-foreground">
        <tr>
          <th className="font-normal">Model</th>
          <th className="font-normal">Where</th>
          <th className="font-normal">Tokens in / out</th>
          <th className="font-normal">Cost</th>
          <th className="font-normal">Cache</th>
        </tr>
      </thead>
      <tbody>
        {e.targets.map((t, i) => (
          <tr key={i}>
            <td className="font-mono">{t.model ?? "?"}</td>
            <td>
              <LocalityTag locality={t.locality} />
            </td>
            <td className="tnum font-mono">
              {formatTokens(t.input_tokens)} / {formatTokens(t.output_tokens)}
            </td>
            <td>{formatCost(t.cost, t.price_known, t.currency)}</td>
            <td>{t.cache.hit ? "hit" : "-"}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function CompareTab({ investigationId, usable, analyses, onAnalysis }: { investigationId: string; usable: AiProvider[]; analyses: Analysis[]; onAnalysis: (id: string) => void }) {
  const [picked, setPicked] = useState<Record<string, string>>({})
  const [mode, setMode] = useState<Mode>("quick")
  const [result, setResult] = useState<{ summary: unknown; at: number } | null>(null)
  const targets: CompareTarget[] = usable.filter((p) => p.id in picked).map((p) => ({ provider_id: p.id, model: picked[p.id] || p.default_model || modelsOf(p)[0] }))
  const valid = targets.length >= 2 && targets.length <= 4 && targets.every((t) => t.model && MODEL_RE.test(t.model))
  const cloud = usable.filter((p) => p.id in picked && p.locality === "cloud")
  const latest = useMemo(() => analyses.find((a) => a.kind === "ai.compare"), [analyses])
  let shown: { summary: unknown; label: string } | null = result ? { summary: result.summary, label: "This run" } : latest ? { summary: latest.result, label: "Latest comparison" } : null
  let summaryError: string | null = null
  let summary = null
  if (shown) {
    try {
      summary = parse(compareSummary, shown.summary, "$.result")
    } catch (err) {
      if (!(err instanceof InvalidResponseError)) throw err
      summaryError = err.message
      shown = null
    }
  }
  return (
    <div className="grid gap-3">
      <p className="text-[11px] text-muted-foreground">Each model analyses the same evidence independently. Results are shown side by side and never averaged.</p>
      <fieldset className="grid gap-1.5">
        <legend className="mb-1 text-xs font-medium">Models (2 to 4)</legend>
        {usable.map((p) => (
          <div key={p.id} className="flex flex-wrap items-center gap-2 text-xs">
            <label className="flex items-center gap-2">
              <Checkbox
                checked={p.id in picked}
                onCheckedChange={(v) =>
                  setPicked((cur) => {
                    const n = { ...cur }
                    if (v === true) n[p.id] = p.default_model ?? modelsOf(p)[0] ?? ""
                    else delete n[p.id]
                    return n
                  })
                }
              />
              {p.name}
            </label>
            <LocalityTag locality={p.locality} />
            {p.id in picked && <ModelInput provider={p} value={picked[p.id]} onChange={(m) => setPicked((cur) => ({ ...cur, [p.id]: m }))} label={`Model for ${p.name}`} />}
          </div>
        ))}
      </fieldset>
      <Field label="Depth">
        {(id) => (
          <select id={id} className={`${nativeSelectClass} w-28`} value={mode} onChange={(e) => setMode(e.target.value as Mode)}>
            <option value="quick">Quick</option>
            <option value="deep">Deep</option>
          </select>
        )}
      </Field>
      <RunFlow
        formKey={`compare|${mode}|${JSON.stringify(targets)}`}
        canEstimate={valid}
        title="Model comparison"
        destination={cloud.map(destinationOf).join(", ") || "cloud providers"}
        estimate={async (budget) => (await estimateAnalysis({ investigation_id: investigationId, operation: "compare", targets, mode, budget: budgetBody(budget) })).estimate}
        submit={(e, approval, budget) => compareModels(compareBody({ investigation_id: investigationId, targets, mode, budget: budgetBody(budget) }, e, approval))}
        extraEstimate={(e) => <CompareTargets e={e} />}
        onDone={(o, list) => {
          if (o.job.result) setResult({ summary: o.job.result, at: Date.now() })
          list.forEach((a) => onAnalysis(a.id))
        }}
      />
      {summaryError && <ErrorNotice error={new InvalidResponseError("$.result", summaryError)} />}
      {shown && summary && <CompareView summary={summary} label={shown.label} />}
    </div>
  )
}

/** Loads AI providers and offers the local-only filter; explains why nothing can run when no provider is usable. */
function ProviderGate({ title, children }: { title: string; children: (usable: AiProvider[]) => ReactNode }) {
  const providers: Query<{ items: AiProvider[] }> = useV1Query("providers", (signal) => listProviders({ signal }))
  const [localOnly, setLocalOnly] = useState(true)
  if (providers.loading && !providers.data) return <Loading label="Loading AI providers…" />
  if (providers.error) {
    if (providers.error.status === 404 || providers.error.code === "feature_unavailable")
      return <Unavailable title={title} reason={providers.error.code === "feature_unavailable" ? providers.error.message : "The AI package is not installed in this Sentinel build."} />
    return <ErrorNotice error={providers.error} onRetry={providers.reload} />
  }
  const enabled = (providers.data?.items ?? []).filter((p) => p.enabled)
  if (!enabled.length)
    return (
      <Unavailable
        title="No AI provider configured"
        reason="Add a local model endpoint (or a cloud provider) in Settings → AI providers. Nothing is sent anywhere until you do."
      />
    )
  const usable = enabled.filter((p) => !localOnly || p.locality === "local")
  return (
    <div className="grid gap-3">
      <ToggleLabel checked={localOnly} onChange={setLocalOnly}>
        Local models only
      </ToggleLabel>
      {!usable.length && <Muted>No enabled local provider. Turn off “Local models only” to choose a cloud provider, or add a local endpoint in Settings.</Muted>}
      {children(usable)}
    </div>
  )
}

/** AI second opinion entry points: explain, evidence-scoped chat, compare models. */
export function AiPanel({
  investigationId,
  analyses,
  onAnalysis,
  onEvidence,
  known,
}: {
  investigationId: string
  analyses: Analysis[]
  onAnalysis: (id: string) => void
  onEvidence: (id: string) => void
  known: Set<string>
}) {
  return (
    <ProviderGate title="AI explanations are not available">
      {(usable) => (
        <Tabs defaultValue="explain" className="flex flex-col rounded-lg border">
          <TabsList aria-label="AI operations">
            <TabsTrigger value="explain">Explain</TabsTrigger>
            <TabsTrigger value="chat">Ask about the evidence</TabsTrigger>
            <TabsTrigger value="compare">Compare models</TabsTrigger>
          </TabsList>
          <TabsContent value="explain" forceMount>
            <ExplainTab investigationId={investigationId} usable={usable} onAnalysis={onAnalysis} />
          </TabsContent>
          <TabsContent value="chat" forceMount>
            <ChatTab investigationId={investigationId} usable={usable} onEvidence={onEvidence} known={known} />
          </TabsContent>
          <TabsContent value="compare" forceMount>
            <CompareTab investigationId={investigationId} usable={usable} analyses={analyses} onAnalysis={onAnalysis} />
          </TabsContent>
        </Tabs>
      )}
    </ProviderGate>
  )
}

/** AI replay entry point (reuses the provider gate and the estimate/approval flow). */
export function AiReplayPanel({ investigationId, onReplay }: { investigationId: string; onReplay: (replayId: string, done: boolean) => void }) {
  return <ProviderGate title="AI replay is not available">{(usable) => <AiReplayFlow investigationId={investigationId} usable={usable} onReplay={onReplay} />}</ProviderGate>
}
