import { useRef, useState, type ReactNode } from "react"
import { Input } from "@/components/ui/input"
import { estimateAnalysis, explain, listChat, listProviders, postChat, replayAi, type Budget, type Mode, type Reasoning } from "@/lib/v1/api"
import { aiReplayBody, chatBody, explainBody } from "@/lib/v1/approvals"
import { REASONING_HELP, REASONING_LABEL } from "@/lib/v1/present"
import { REASONING_LEVELS, type AiProvider } from "@/lib/v1/types"
import { ErrorNotice, Field, H3, Loading, LocalityTag, Muted, nativeSelectClass, textareaClass, Unavailable } from "@/features/shared/kit"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/features/shared/layout"
import { useV1Query, type Query } from "@/features/shared/useV1"
import { RunFlow } from "./RunFlow"
import { AgentTab } from "./AgentTab"
import { suggestQuery, WebSearchStep } from "./WebSearchStep"
import { ChatMessages } from "./views"

const MODEL_RE = /^[A-Za-z0-9._:/@+-]{1,200}$/
const ENTER = "motion-safe:animate-in motion-safe:fade-in-0 motion-safe:slide-in-from-bottom-1 motion-safe:duration-200"

/** Budget fields that are set (the server normalizes missing ones to null). */
const budgetBody = (b: Budget): Budget | undefined => (b.max_cost !== undefined || b.max_tokens !== undefined ? b : undefined)

function modelsOf(p: AiProvider) {
  return p.models ?? (p.default_model ? [p.default_model] : [])
}

function ModelInput({ provider, value, onChange, disabled }: { provider: AiProvider; value: string; onChange: (m: string) => void; disabled?: boolean }) {
  const models = modelsOf(provider)
  return (
    <Field label="Model" hint={provider.models === null ? "Models not discovered yet; type the exact model id." : undefined}>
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

/** Provider + model + depth + reasoning for a single-provider operation (explain, chat, replay). */
function useSinglePick(usable: AiProvider[]) {
  const [providerId, setProviderId] = useState("")
  const [model, setModel] = useState("")
  const [mode, setMode] = useState<Mode>("quick")
  const [reasoning, setReasoning] = useState<Reasoning>("off")
  const provider = usable.find((p) => p.id === providerId) ?? usable[0] ?? null
  const models = provider ? modelsOf(provider) : []
  const chosen = model && provider && (provider.models === null || models.includes(model)) ? model : (provider?.default_model ?? models[0] ?? "")
  const valid = !!provider && MODEL_RE.test(chosen)
  const fields = (disabled: boolean) =>
    provider && (
      <div className="grid gap-1.5">
        <div className="flex flex-wrap items-end gap-3">
          <Field label="Provider">
            {(id) => (
              <span className="flex items-center gap-2">
                <select id={id} className={nativeSelectClass} value={provider.id} onChange={(e) => setProviderId(e.target.value)} disabled={disabled}>
                  {usable.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.locality})
                    </option>
                  ))}
                </select>
                <LocalityTag locality={provider.locality} />
              </span>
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
          <Field label="Reasoning">
            {(id) => (
              <select id={id} className={nativeSelectClass} value={reasoning} onChange={(e) => setReasoning(e.target.value as Reasoning)} disabled={disabled}>
                {REASONING_LEVELS.map((l) => (
                  <option key={l} value={l}>
                    {REASONING_LABEL[l]}
                  </option>
                ))}
              </select>
            )}
          </Field>
        </div>
        <p className="text-[11px] text-muted-foreground">
          Depth: Quick reads the most relevant evidence, Deep reads more and takes longer. Reasoning: {REASONING_HELP}
        </p>
      </div>
    )
  return { provider, model: chosen, mode, reasoning, valid, fields }
}

const destinationOf = (p: AiProvider | null) => (p ? `${p.name} · ${p.endpoint_host ?? "unknown host"}` : "cloud provider")

function ExplainTab({ investigationId, usable, onAnalysis }: { investigationId: string; usable: AiProvider[]; onAnalysis: (id: string) => void }) {
  const pick = useSinglePick(usable)
  if (!pick.provider) return <Muted>No enabled provider is available.</Muted>
  const p = pick.provider
  return (
    <div className={`grid gap-3 ${ENTER}`}>
      <div>
        <H3 className="mt-0">Explain this investigation</H3>
        <p className="text-xs text-muted-foreground">
          The model reads the evidence collected here and gives a plain-language second opinion: what it is, what supports or contradicts a concern, and what you could do next.
          Nothing runs until you press Run.
        </p>
      </div>
      {pick.fields(false)}
      <RunFlow
        formKey={`explain|${p.id}|${pick.model}|${pick.mode}|${pick.reasoning}`}
        canEstimate={pick.valid}
        title="AI explanation"
        destination={destinationOf(p)}
        estimate={async (budget) =>
          (await estimateAnalysis({ investigation_id: investigationId, operation: "explain", provider_id: p.id, model: pick.model, mode: pick.mode, reasoning: pick.reasoning, budget: budgetBody(budget) }))
            .estimate
        }
        submit={(e, approval, budget) =>
          explain(explainBody({ investigation_id: investigationId, provider_id: p.id, model: pick.model, mode: pick.mode, reasoning: pick.reasoning, budget: budgetBody(budget) }, e, approval))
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
  if (!pick.provider) return <Muted>No enabled provider is available.</Muted>
  const p = pick.provider
  return (
    <div className={`grid gap-3 ${ENTER}`}>
      {pick.fields(false)}
      <RunFlow
        formKey={`replay|${p.id}|${pick.model}|${pick.mode}|${pick.reasoning}`}
        canEstimate={pick.valid}
        title="AI replay"
        destination={destinationOf(p)}
        estimate={async (budget) =>
          (await estimateAnalysis({ investigation_id: investigationId, operation: "explain", provider_id: p.id, model: pick.model, mode: pick.mode, reasoning: pick.reasoning, budget: budgetBody(budget) }))
            .estimate
        }
        submit={async (e, approval, budget) => {
          const r = await replayAi(
            investigationId,
            aiReplayBody({ investigation_id: investigationId, provider_id: p.id, model: pick.model, mode: pick.mode, reasoning: pick.reasoning, budget: budgetBody(budget) }, e, approval),
          )
          last.current = r.replay.id
          onReplay(r.replay.id, false)
          return r
        }}
        onDone={() => last.current && onReplay(last.current, true)}
      />
    </div>
  )
}

function AskTab({
  investigationId,
  usable,
  onEvidence,
  known,
  message,
  onMessage,
  webQuery,
  onChanged,
}: {
  investigationId: string
  usable: AiProvider[]
  onEvidence: (id: string) => void
  known: Set<string>
  message: string
  onMessage: (m: string) => void
  webQuery?: string
  onChanged?: () => void
}) {
  const pick = useSinglePick(usable)
  const chat = useV1Query(`chat:${investigationId}`, (signal) => listChat(investigationId, { limit: 200 }, { signal }))
  const [web, setWeb] = useState(false)
  const [searched, setSearched] = useState(false)
  const p = pick.provider
  const text = message.trim()
  return (
    <div className={`grid gap-3 ${ENTER}`}>
      <div>
        <H3 className="mt-0">Ask about the evidence</H3>
        <p className="text-xs text-muted-foreground">
          Questions are answered only from this investigation's evidence. Answers cite evidence ids and list what is unknown; they never trigger lookups or actions. If you turn on web search below, it runs first as its own approved step and its result is added to the evidence.
        </p>
      </div>
      {chat.error && <ErrorNotice error={chat.error} onRetry={chat.reload} />}
      {chat.loading && !chat.data && <Loading label="Loading conversation…" />}
      {chat.data && <ChatMessages messages={chat.data.items} onEvidence={onEvidence} known={known} />}
      {!p ? (
        <Muted>No enabled provider is available.</Muted>
      ) : (
        <>
          <Field label="Question" hint={`${text.length} / 4000 characters`}>
            {(id) => <textarea id={id} className={textareaClass} value={message} maxLength={4000} onChange={(e) => onMessage(e.target.value)} placeholder="e.g. Is the executable signed?" />}
          </Field>
          {pick.fields(false)}
          <WebSearchStep
            investigationId={investigationId}
            defaultQuery={suggestQuery(webQuery)}
            on={web}
            onToggle={setWeb}
            searched={searched}
            onSearched={() => {
              setSearched(true)
              onChanged?.()
            }}
          />
          <RunFlow
            formKey={`chat|${p.id}|${pick.model}|${pick.mode}|${pick.reasoning}|${text}|web:${web && searched}`}
            canEstimate={pick.valid && text.length > 0}
            disabled={web && !searched}
            title="AI answer"
            destination={destinationOf(p)}
            estimate={async (budget) =>
              (
                await estimateAnalysis({
                  investigation_id: investigationId,
                  operation: "chat",
                  provider_id: p.id,
                  model: pick.model,
                  mode: pick.mode,
                  reasoning: pick.reasoning,
                  message: text,
                  budget: budgetBody(budget),
                })
              ).estimate
            }
            submit={async (e, approval, budget) => {
              const r = await postChat(
                investigationId,
                chatBody({ message: text, provider_id: p.id, model: pick.model, mode: pick.mode, reasoning: pick.reasoning, budget: budgetBody(budget) }, e, approval),
              )
              chat.reload()
              return r
            }}
            onDone={() => {
              onMessage("")
              chat.reload()
            }}
          />
        </>
      )}
    </div>
  )
}

/**
 * Loads AI providers (all enabled ones; local first, with a locality tag) and explains why nothing can run when none is
 * configured. Cloud providers stay behind the preview + approval flow of `RunFlow`.
 */
function ProviderGate({ title, children }: { title: string; children: (usable: AiProvider[]) => ReactNode }) {
  const providers: Query<{ items: AiProvider[] }> = useV1Query("providers", (signal) => listProviders({ signal }))
  if (providers.loading && !providers.data) return <Loading label="Loading AI providers…" />
  if (providers.error) {
    if (providers.error.status === 404 || providers.error.code === "feature_unavailable")
      return <Unavailable title={title} reason={providers.error.code === "feature_unavailable" ? providers.error.message : "The AI package is not installed in this Sentinel build."} />
    return <ErrorNotice error={providers.error} onRetry={providers.reload} />
  }
  // Array.prototype.sort is stable: local providers first, otherwise the server's order.
  const enabled = (providers.data?.items ?? []).filter((p) => p.enabled).sort((a, b) => Number(b.locality === "local") - Number(a.locality === "local"))
  if (!enabled.length)
    return (
      <Unavailable
        title="No AI provider configured"
        reason="Add a local model endpoint (or a cloud provider) in Settings → AI providers. Nothing is sent anywhere until you do."
      />
    )
  return <>{children(enabled)}</>
}

function AiTabs({
  investigationId,
  onAnalysis,
  onEvidence,
  known,
  initialQuestion,
  webQuery,
  onChanged,
}: {
  investigationId: string
  onAnalysis: (id: string) => void
  onEvidence: (id: string) => void
  known: Set<string>
  initialQuestion?: string
  webQuery?: string
  onChanged?: () => void
}) {
  const [tab, setTab] = useState(initialQuestion ? "ask" : "explain")
  const [question, setQuestion] = useState(initialQuestion ?? "")
  const [seen, setSeen] = useState(initialQuestion)
  // A new prefilled question (e.g. from a recommendation button) opens the Ask tab with it.
  if (initialQuestion !== seen) {
    setSeen(initialQuestion)
    if (initialQuestion) {
      setQuestion(initialQuestion)
      setTab("ask")
    }
  }
  return (
    <Tabs value={tab} onValueChange={setTab} className="flex flex-col rounded-lg border">
      <TabsList aria-label="AI operations">
        <TabsTrigger value="explain">Explain</TabsTrigger>
        <TabsTrigger value="ask">Ask</TabsTrigger>
        <TabsTrigger value="agent">Agent</TabsTrigger>
      </TabsList>
      <TabsContent value="explain" forceMount>
        <ProviderGate title="AI explanations are not available">{(usable) => <ExplainTab investigationId={investigationId} usable={usable} onAnalysis={onAnalysis} />}</ProviderGate>
      </TabsContent>
      <TabsContent value="ask" forceMount>
        <ProviderGate title="Asking about evidence is not available">
          {(usable) => (
            <AskTab investigationId={investigationId} usable={usable} onEvidence={onEvidence} known={known} message={question} onMessage={setQuestion} webQuery={webQuery} onChanged={onChanged} />
          )}
        </ProviderGate>
      </TabsContent>
      <TabsContent value="agent" forceMount>
        <AgentTab investigationId={investigationId} />
      </TabsContent>
    </Tabs>
  )
}

/** AI second opinion entry points: explain and evidence-scoped ask. `initialQuestion` opens Ask with that question prefilled. */
export function AiPanel({
  investigationId,
  onAnalysis,
  onEvidence,
  known,
  initialQuestion,
  webQuery,
  onChanged,
}: {
  investigationId: string
  onAnalysis: (id: string) => void
  onEvidence: (id: string) => void
  known: Set<string>
  initialQuestion?: string
  /** Suggested web-search text (the investigation's label). */
  webQuery?: string
  /** Called after a web search added evidence, so the parent reloads it. */
  onChanged?: () => void
}) {
  return (
    <AiTabs investigationId={investigationId} onAnalysis={onAnalysis} onEvidence={onEvidence} known={known} initialQuestion={initialQuestion} webQuery={webQuery} onChanged={onChanged} />
  )
}

/** AI replay entry point (reuses the provider gate and the estimate/approval flow). */
export function AiReplayPanel({ investigationId, onReplay }: { investigationId: string; onReplay: (replayId: string, done: boolean) => void }) {
  return <ProviderGate title="AI replay is not available">{(usable) => <AiReplayFlow investigationId={investigationId} usable={usable} onReplay={onReplay} />}</ProviderGate>
}
