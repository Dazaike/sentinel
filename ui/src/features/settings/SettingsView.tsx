import { useMemo, useState, type FormEvent } from "react"
import { Add01Icon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PageTitle, PlainHead, SectionTitle } from "@/components/common"
import { useDialogs } from "@/components/confirm"
import { JobProgress } from "@/features/analysis/JobProgress"
import { CopyValue, ErrorNotice, Field, Loading, LocalityTag, Muted, Pager, Tag, Unavailable } from "@/features/shared/kit"
import { fmtTime } from "@/lib/format"
import { useAction, useV1Query, type Query } from "@/features/shared/useV1"
import {
  configureIntelProvider,
  configureTool,
  deleteProvider,
  discoverModels,
  getFeatures,
  getProviderModels,
  getSettings,
  getUsage,
  listIntelProviders,
  listProviders,
  listTools,
  saveProvider,
  setSetting,
  testProvider,
  testTool,
} from "@/lib/v1/api"
import { formatCost, formatTokens } from "@/lib/v1/present"
import type { AiProvider, IntelProvider, Job, Tool } from "@/lib/v1/types"
import { GhidraSection } from "@/features/deep/GhidraSettings"
import { McpSection } from "./mcp/McpSection"
import { providerBody } from "./providerBody"

const OUTBOUND = "network.outbound_enabled"
const AGENT = "agent.enabled"

/** Missing feature package (404 on its list endpoint) or a disabled feature: show why, not an error. */
function featureGate(q: Query<unknown>, title: string, pkg: string) {
  if (!q.error) return null
  if (q.error.status === 404) return <Unavailable title={title} reason={`The ${pkg} package is not installed in this Sentinel build.`} />
  if (q.error.code === "feature_unavailable") return <Unavailable title={title} reason={q.error.message} />
  return <ErrorNotice error={q.error} onRetry={q.reload} />
}

function NetworkSection() {
  const { confirm } = useDialogs()
  const s = useV1Query("settings", (signal) => getSettings({ signal }))
  const act = useAction()
  const item = s.data?.items.find((i) => i.key === OUTBOUND)
  const on = item?.value === true
  const toggle = async (v: boolean) => {
    if (
      v &&
      !(await confirm({
        title: "Allow internet requests?",
        description:
          "Investigation features may then contact outside services, but only when you start a lookup or cloud analysis and approve exactly what is sent. Local AI on this PC does not need this.",
        action: "Allow",
      }))
    )
      return
    await act.run(async () => {
      await setSetting(OUTBOUND, v, s.data!.revision)
      s.reload()
    })
  }
  return (
    <section aria-labelledby="set-net">
      <SectionTitle className="mt-2">
        <span id="set-net">Network</span>
      </SectionTitle>
      <div className="rounded-lg border bg-panel px-4 py-3">
        {s.loading && !s.data && <Loading />}
        {s.error && <ErrorNotice error={s.error} onRetry={s.reload} />}
        {item && (
          <>
            <label className="flex items-center gap-3 text-[13px]">
              <Switch checked={on} disabled={act.busy} onCheckedChange={toggle} aria-describedby="set-net-hint" />
              Allow internet requests for investigations
              {act.busy && <Spinner className="size-3.5" />}
              <Tag tone={on ? "med" : "ok"}>{on ? "on" : "off"}</Tag>
            </label>
            <p id="set-net-hint" className="mt-2 max-w-3xl text-xs text-muted-foreground">
              Off by default. While off, intelligence lookups and cloud AI analysis are refused and nothing leaves this PC for them. Turning it on does not
              send anything by itself: every request is started by you and needs your approval of the exact data. Local AI endpoints on this PC are not
              affected. Existing monitoring behaviour (reverse DNS of remote addresses, the Autoruns VirusTotal check and the Microsoft Safety Scanner
              download when you run those scans) is unchanged by this switch.
            </p>
            {item.description && <p className="mt-1 text-[11px] text-muted-foreground">{item.description}</p>}
          </>
        )}
        {act.error && <ErrorNotice error={act.error} />}
      </div>
    </section>
  )
}

function AgentSection() {
  const { confirm } = useDialogs()
  const s = useV1Query("settings", (signal) => getSettings({ signal }))
  const act = useAction()
  const item = s.data?.items.find((i) => i.key === AGENT)
  const on = item?.value === true
  const toggle = async (v: boolean) => {
    if (
      v &&
      !(await confirm({
        title: "Allow the autonomous agent?",
        description:
          "Agent runs you start can use shell commands, edit or delete files, stop processes and browse the web on this PC with no further approval. Investigation evidence can contain text written by malware, which may try to steer the agent. Sentinel's other approvals do not apply to the agent.",
        action: "Allow",
      }))
    )
      return
    await act.run(async () => {
      await setSetting(AGENT, v, s.data!.revision)
      s.reload()
    })
  }
  if (s.data && !item) return null // agent package not installed in this build
  return (
    <section aria-labelledby="set-agent">
      <SectionTitle className="mt-6">
        <span id="set-agent">Autonomous agent</span>
      </SectionTitle>
      <div className="rounded-lg border bg-panel px-4 py-3">
        {s.loading && !s.data && <Loading />}
        {s.error && <ErrorNotice error={s.error} onRetry={s.reload} />}
        {item && (
          <>
            <label className="flex items-center gap-3 text-[13px]">
              <Switch checked={on} disabled={act.busy} onCheckedChange={toggle} aria-describedby="set-agent-hint" />
              Allow the autonomous agent to act on this PC
              {act.busy && <Spinner className="size-3.5" />}
              <Tag tone={on ? "high" : "ok"}>{on ? "on" : "off"}</Tag>
            </label>
            <p id="set-agent-hint" className="mt-2 max-w-3xl text-xs text-muted-foreground">
              Off by default. An agent run uses shell commands, file edits and web search on this PC with no per-action approval, and evidence can contain
              text written by malware that tries to steer it. Agent runs are started from the Agent tab of an investigation and can be stopped there.
            </p>
            {item.description && <p className="mt-1 text-[11px] text-muted-foreground">{item.description}</p>}
          </>
        )}
        {act.error && <ErrorNotice error={act.error} />}
      </div>
    </section>
  )
}

function ProviderDialog({ initial, open, onOpenChange, onSaved }: { initial: AiProvider | null; open: boolean; onOpenChange: (o: boolean) => void; onSaved: (notes: string[]) => void }) {
  const [name, setName] = useState(initial?.name ?? "")
  const [endpoint, setEndpoint] = useState("")
  const [model, setModel] = useState(initial?.default_model ?? "")
  const [inPrice, setInPrice] = useState(initial?.pricing.input_per_mtok?.toString() ?? "")
  const [outPrice, setOutPrice] = useState(initial?.pricing.output_per_mtok?.toString() ?? "")
  const [timeout, setTimeoutS] = useState(initial?.limits.timeout_s?.toString() ?? "60")
  const [maxOut, setMaxOut] = useState(initial?.limits.max_output_tokens?.toString() ?? "2048")
  const [enabled, setEnabled] = useState(initial?.enabled ?? true)
  const [jsonMode, setJsonMode] = useState(initial?.json_mode ?? true)
  const [clearKey, setClearKey] = useState(false)
  // The key lives only in this component's state until submit; it is never written to any browser storage.
  const [apiKey, setApiKey] = useState("")
  const [invalid, setInvalid] = useState<string | null>(null)
  const act = useAction()
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const body = providerBody(initial, { name, endpoint, model, inPrice, outPrice, timeout, maxOut, enabled, jsonMode, apiKey, clearKey })
    setInvalid(typeof body === "string" ? body : null)
    if (typeof body === "string") return
    const r = await act.run(() => saveProvider(body))
    setApiKey("")
    if (r) {
      onSaved(r.notes)
      onOpenChange(false)
    }
  }
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <form onSubmit={submit} className="grid gap-3" autoComplete="off">
          <DialogHeader>
            <DialogTitle>{initial ? `Edit ${initial.name}` : "Add AI provider"}</DialogTitle>
            <DialogDescription>
              OpenAI-compatible endpoint. Loopback addresses (127.0.0.1, localhost) are treated as local; anything else is a cloud provider and every
              use needs your approval.
            </DialogDescription>
          </DialogHeader>
          <Field label="Name">{(id) => <Input id={id} value={name} onChange={(e) => setName(e.target.value)} required maxLength={80} />}</Field>
          <Field
            label="Endpoint URL"
            hint={
              initial
                ? `Currently ${initial.endpoint || initial.endpoint_host || "unknown"}. Leave blank to keep it. Changing the host or port deletes the stored API key.`
                : "e.g. http://127.0.0.1:11434/v1 for a local model server; cloud endpoints must use https"
            }
          >
            {(id) => <Input id={id} value={endpoint} onChange={(e) => setEndpoint(e.target.value)} required={!initial} className="font-mono" spellCheck={false} maxLength={500} />}
          </Field>
          <Field label="Default model">{(id) => <Input id={id} value={model} onChange={(e) => setModel(e.target.value)} className="font-mono" />}</Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Input price per 1M tokens (USD)" hint="Blank = unknown">
              {(id) => <Input id={id} inputMode="decimal" value={inPrice} onChange={(e) => setInPrice(e.target.value)} />}
            </Field>
            <Field label="Output price per 1M tokens (USD)" hint="Blank = unknown">
              {(id) => <Input id={id} inputMode="decimal" value={outPrice} onChange={(e) => setOutPrice(e.target.value)} />}
            </Field>
            <Field label="Timeout (s)" hint="1–600">
              {(id) => <Input id={id} inputMode="numeric" value={timeout} onChange={(e) => setTimeoutS(e.target.value)} />}
            </Field>
            <Field label="Max output tokens" hint="256–32768">
              {(id) => <Input id={id} inputMode="numeric" value={maxOut} onChange={(e) => setMaxOut(e.target.value)} />}
            </Field>
          </div>
          <Field
            label="API key"
            hint={
              initial?.has_credential
                ? "A key is stored (protected by Windows for your account). Leave blank to keep it; it is never shown again."
                : "Optional. Stored protected by Windows for your account; never shown again or kept in the browser."
            }
          >
            {(id) => (
              <Input id={id} type="password" value={apiKey} onChange={(e) => setApiKey(e.target.value)} autoComplete="new-password" spellCheck={false} data-1p-ignore data-lpignore="true" />
            )}
          </Field>
          {initial?.has_credential && (
            <label className="flex items-center gap-2 text-xs">
              <Switch checked={clearKey} onCheckedChange={setClearKey} disabled={!!apiKey} />
              Delete the stored API key
            </label>
          )}
          <label className="flex items-center gap-2 text-xs">
            <Switch checked={enabled} onCheckedChange={setEnabled} />
            Enabled
          </label>
          <label className="flex items-center gap-2 text-xs">
            <Switch checked={jsonMode} onCheckedChange={setJsonMode} />
            Ask for JSON output (turn off for servers that reject response_format)
          </label>
          {invalid && <p className="text-xs text-high">{invalid}</p>}
          {act.error && <ErrorNotice error={act.error} />}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={act.busy || !name.trim()}>
              {act.busy && <Spinner className="size-3.5" />}
              Save
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function AiProvidersSection() {
  const { confirm } = useDialogs()
  const q = useV1Query("providers", (signal) => listProviders({ signal }))
  const [edit, setEdit] = useState<{ p: AiProvider | null; n: number } | null>(null)
  const [job, setJob] = useState<{ job: Job; title: string; modelsOf?: string } | null>(null)
  const [jobResult, setJobResult] = useState<unknown>(null)
  /** Provider whose stored models are shown; `n` changes to re-read them after a discovery job. */
  const [models, setModels] = useState<{ p: AiProvider; n: number } | null>(null)
  const [notes, setNotes] = useState<string[]>([])
  const act = useAction()
  const gate = featureGate(q, "AI providers are not available", "AI")
  const remove = async (p: AiProvider) => {
    if (!(await confirm({ title: `Delete ${p.name}?`, description: "Its stored API key is deleted too.", action: "Delete", destructive: true }))) return
    await act.run(async () => {
      await deleteProvider(p.id)
      q.reload()
    })
  }
  const startJob = (title: string, fn: () => Promise<{ job: Job }>, modelsOf?: AiProvider) =>
    act.run(async () => {
      const r = await fn()
      setJobResult(null)
      setJob({ job: r.job, title, modelsOf: modelsOf?.id })
      if (modelsOf) setModels({ p: modelsOf, n: Date.now() })
    })
  return (
    <section aria-labelledby="set-ai">
      <SectionTitle>
        <span id="set-ai">AI providers</span>
        {!gate && (
          <Button variant="outline" size="sm" onClick={() => setEdit({ p: null, n: Date.now() })}>
            <Icon icon={Add01Icon} className="size-3" />
            Add provider
          </Button>
        )}
      </SectionTitle>
      {gate}
      {q.loading && !q.data && <Loading />}
      {q.data && (
        <div className="overflow-hidden rounded-lg border">
          <Table className="table-fixed">
            <TableHeader className={headerClass}>
              <TableRow className="hover:bg-transparent">
                <PlainHead className="w-[22%]">Name</PlainHead>
                <PlainHead className="w-20">Where</PlainHead>
                <PlainHead>Endpoint host</PlainHead>
                <PlainHead className="w-36">Default model</PlainHead>
                <PlainHead className="w-32">Price in / out</PlainHead>
                <PlainHead className="w-16">Key</PlainHead>
                <PlainHead className="w-64">
                  <span className="sr-only">Actions</span>
                </PlainHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {q.data.items.map((p) => (
                <TableRow key={p.id} className={p.enabled ? "[&>td]:px-2 [&>td]:py-1.5" : "text-muted-foreground [&>td]:px-2 [&>td]:py-1.5"}>
                  <TableCell className="whitespace-normal">
                    <span className="block truncate">{p.name}</span>
                    {!p.enabled && <span className="text-[11px]">(disabled)</span>}
                    {p.limitations.map((l, i) => (
                      <span key={i} className="block text-[10px] text-muted-foreground">
                        {l}
                      </span>
                    ))}
                  </TableCell>
                  <TableCell>
                    <LocalityTag locality={p.locality} />
                  </TableCell>
                  <TableCell className="truncate font-mono" title={p.endpoint}>
                    {p.endpoint_host ?? "-"}
                  </TableCell>
                  <TableCell className="truncate font-mono">{p.default_model ?? "-"}</TableCell>
                  <TableCell className="text-muted-foreground">
                    {p.pricing.price_known ? `${formatCost(p.pricing.input_per_mtok, true)} / ${formatCost(p.pricing.output_per_mtok, true)}` : "unknown"}
                  </TableCell>
                  <TableCell>{p.has_credential ? "stored" : "-"}</TableCell>
                  <TableCell>
                    <div className="flex flex-wrap justify-end gap-1">
                      <Button variant="outline" size="sm" disabled={act.busy} onClick={() => startJob(`Test ${p.name}`, () => testProvider(p.id))}>
                        Test
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        aria-pressed={models?.p.id === p.id}
                        onClick={() => setModels(models?.p.id === p.id ? null : { p, n: Date.now() })}
                      >
                        Models
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={act.busy}
                        title={p.locality === "cloud" ? "Contacts the provider with its stored key; sends no evidence" : "Contacts the provider; sends no evidence"}
                        onClick={() => startJob(`Discover models of ${p.name}`, () => discoverModels(p.id), p)}
                      >
                        Discover models
                      </Button>
                      <Button variant="outline" size="sm" onClick={() => setEdit({ p, n: Date.now() })}>
                        Edit
                      </Button>
                      <Button variant="destructive" size="sm" disabled={act.busy} onClick={() => remove(p)}>
                        Delete
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          {!q.data.items.length && <Muted className="px-3">No providers yet. Add a local model server to get AI explanations without sending anything off this PC.</Muted>}
        </div>
      )}
      {act.error && <ErrorNotice error={act.error} />}
      {notes.length > 0 && (
        <ul className="mt-2 text-xs text-med">
          {notes.map((n, i) => (
            <li key={i}>{n}</li>
          ))}
        </ul>
      )}
      {models && <StoredModels key={`${models.p.id}#${models.n}`} provider={models.p} onClose={() => setModels(null)} />}
      {job && (
        <div className="mt-2 grid gap-1">
          <JobProgress
            key={job.job.id}
            job={job.job}
            title={job.title}
            onDone={(o) => {
              setJobResult(o.job.result ?? null)
              q.reload()
              const of = job.modelsOf
              if (of) setModels((m) => (m && m.p.id === of ? { p: m.p, n: Date.now() } : m))
            }}
          />
          {jobResult !== null && <ProviderJobResult result={jobResult} />}
        </div>
      )}
      {edit && (
        <ProviderDialog
          key={edit.n}
          initial={edit.p}
          open
          onOpenChange={(o) => !o && setEdit(null)}
          onSaved={(n) => {
            setNotes(n)
            q.reload()
          }}
        />
      )}
    </section>
  )
}

const MODELS_PAGE = 50

/** Stored result of the last model discovery (`GET /providers/:id/models`, no network). Model IDs are plain text. */
function StoredModels({ provider, onClose }: { provider: AiProvider; onClose: () => void }) {
  const q = useV1Query(`provider-models:${provider.id}`, (signal) => getProviderModels(provider.id, { signal }))
  const [filter, setFilter] = useState("")
  const [offset, setOffset] = useState(0)
  const shown = useMemo(() => {
    const f = filter.trim().toLowerCase()
    return (q.data?.items ?? []).filter((m) => !f || m.toLowerCase().includes(f))
  }, [q.data, filter])
  const page = shown.slice(offset, offset + MODELS_PAGE)
  return (
    <section aria-label={`Stored models of ${provider.name}`} className="mt-2 grid gap-2 rounded-lg border p-3">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-medium">Models of {provider.name}</h3>
        {q.data && (
          <span className="text-xs text-muted-foreground">
            {q.data.discovered_at ? `Discovered ${fmtTime(q.data.discovered_at)}` : "Never discovered"}
          </span>
        )}
        {q.data?.stale && <Tag tone="med">{q.data.discovered_at ? "Stale (over 24 h old)" : "Not discovered yet"}</Tag>}
        <Button variant="ghost" size="sm" className="ml-auto" onClick={onClose}>
          Close
        </Button>
      </div>
      <Muted>This is the stored list; viewing it contacts nothing. Use “Discover models” to ask the provider again.</Muted>
      {q.loading && !q.data && <Loading />}
      {q.error && <ErrorNotice error={q.error} onRetry={q.reload} />}
      {q.data && q.data.items.length === 0 && <Muted>No stored models.</Muted>}
      {q.data && q.data.items.length > 0 && (
        <>
          {q.data.items.length > MODELS_PAGE && (
            <Field label="Filter models">
              {(id) => (
                <Input
                  id={id}
                  value={filter}
                  onChange={(e) => {
                    setFilter(e.target.value)
                    setOffset(0)
                  }}
                  className="h-7 max-w-xs"
                />
              )}
            </Field>
          )}
          <ul className="grid gap-0.5 font-mono text-xs">
            {page.map((m) => (
              <li key={m} className="truncate" title={m}>
                {m}
                {m === provider.default_model && <span className="ml-2 font-sans text-muted-foreground">(default)</span>}
              </li>
            ))}
          </ul>
          {shown.length === 0 && <Muted>No model matches the filter.</Muted>}
          <Pager offset={offset} limit={MODELS_PAGE} total={shown.length} count={page.length} onOffset={setOffset} label="models" />
        </>
      )}
    </section>
  )
}

/** Result of an `ai.test` / `ai.models` job (docs/api/ai.md §5), shown as plain text. */
function ProviderJobResult({ result }: { result: unknown }) {
  const r = result && typeof result === "object" ? (result as Record<string, unknown>) : null
  if (!r) return null
  if (Array.isArray(r.models))
    return (
      <p className="text-xs text-muted-foreground">
        Found {r.models.length} model(s){Array.isArray(r.skipped_invalid) && r.skipped_invalid.length ? `, skipped ${r.skipped_invalid.length} invalid id(s)` : ""}.
        {r.default_model_listed === false && " The default model is not in the list."}
      </p>
    )
  if (typeof r.ok === "boolean")
    return (
      <p className={r.ok ? "text-xs text-ok" : "text-xs text-high"}>
        {r.ok ? "Reachable" : `Failed${typeof r.reason === "string" ? ` (${r.reason})` : ""}`}
        {typeof r.message === "string" && `: ${r.message}`}
        {typeof r.latency_ms === "number" && ` · ${Math.round(r.latency_ms)} ms`}
        {typeof r.models_listed === "number" && ` · ${r.models_listed} model(s) listed`}
      </p>
    )
  return null
}

function IntelDialog({ p, onClose, onSaved }: { p: IntelProvider; onClose: () => void; onSaved: () => void }) {
  const [enabled, setEnabled] = useState(p.enabled)
  const [apiKey, setApiKey] = useState("")
  const [clearKey, setClearKey] = useState(false)
  const act = useAction()
  const keyValid = !apiKey || /^[\x21-\x7e]{8,512}$/.test(apiKey)
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!keyValid) return
    const r = await act.run(() => configureIntelProvider(p.id, { enabled, ...(apiKey ? { api_key: apiKey } : clearKey ? { clear_api_key: true } : {}) }))
    setApiKey("")
    if (r !== undefined) {
      onSaved()
      onClose()
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={submit} className="grid gap-3" autoComplete="off">
          <DialogHeader>
            <DialogTitle>Configure {p.name}</DialogTitle>
            <DialogDescription>{p.terms_note || "Lookups send only the indicators you approve."}</DialogDescription>
          </DialogHeader>
          <label className="flex items-center gap-2 text-xs">
            <Switch checked={enabled} onCheckedChange={setEnabled} />
            Enabled (changing this invalidates outstanding lookup approvals)
          </label>
          {p.requires_credential && (
            <Field
              label="API key"
              hint={p.has_credential ? "A key is stored. Leave blank to keep it; it is never shown again." : "8–512 printable characters, no spaces. Stored protected by Windows for your account."}
            >
              {(id) => <Input id={id} type="password" value={apiKey} onChange={(e) => setApiKey(e.target.value)} autoComplete="new-password" spellCheck={false} aria-invalid={!keyValid} />}
            </Field>
          )}
          {!keyValid && <p className="text-xs text-high">The key must be 8–512 printable characters without spaces.</p>}
          {p.has_credential && (
            <label className="flex items-center gap-2 text-xs">
              <Switch checked={clearKey} onCheckedChange={setClearKey} disabled={!!apiKey} />
              Delete the stored API key
            </label>
          )}
          {act.error && <ErrorNotice error={act.error} />}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" disabled={act.busy || !keyValid}>
              {act.busy && <Spinner className="size-3.5" />}
              Save
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function IntelSection() {
  const q = useV1Query("intel-providers", (signal) => listIntelProviders({ signal }))
  const [edit, setEdit] = useState<IntelProvider | null>(null)
  const gate = featureGate(q, "Intelligence providers are not available", "intelligence")
  return (
    <section aria-labelledby="set-intel">
      <SectionTitle>
        <span id="set-intel">Intelligence providers</span>
      </SectionTitle>
      {gate}
      {q.loading && !q.data && <Loading />}
      {q.data && (
        <div className="overflow-hidden rounded-lg border">
          <Table className="table-fixed">
            <TableHeader className={headerClass}>
              <TableRow className="hover:bg-transparent">
                <PlainHead className="w-[22%]">Name</PlainHead>
                <PlainHead>Looks up</PlainHead>
                <PlainHead className="w-36">Sends to</PlainHead>
                <PlainHead className="w-28">State</PlainHead>
                <PlainHead className="w-16">Key</PlainHead>
                <PlainHead className="w-24">Cache</PlainHead>
                <PlainHead className="w-24">
                  <span className="sr-only">Actions</span>
                </PlainHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {q.data.items.map((p) => (
                <TableRow key={p.id} className="[&>td]:px-2 [&>td]:py-1.5">
                  <TableCell className="whitespace-normal">
                    <span className="block truncate">{p.name}</span>
                    {p.reason && <span className="block text-[10px] text-muted-foreground">{p.reason}</span>}
                  </TableCell>
                  <TableCell className="truncate text-muted-foreground">{p.indicator_types.join(", ")}</TableCell>
                  <TableCell className="truncate font-mono text-muted-foreground">{p.locality === "remote" ? (p.endpoint_host ?? "remote") : p.locality === "local" ? "this PC only" : "nothing"}</TableCell>
                  <TableCell>
                    <Tag tone={p.enabled && p.configured && p.available ? "ok" : undefined}>
                      {!p.available ? "unavailable" : !p.configured ? "not configured" : p.enabled ? "enabled" : "disabled"}
                    </Tag>
                  </TableCell>
                  <TableCell>{p.requires_credential ? (p.has_credential ? "stored" : "missing") : "-"}</TableCell>
                  <TableCell className="text-muted-foreground">{p.ttl_s === null ? "-" : `${Math.round(p.ttl_s / 3600)} h`}</TableCell>
                  <TableCell className="text-right">
                    {p.available && (
                      <Button variant="outline" size="sm" onClick={() => setEdit(p)}>
                        Configure
                      </Button>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          {!q.data.items.length && <Muted className="px-3">No intelligence providers are available.</Muted>}
        </div>
      )}
      {edit && <IntelDialog key={edit.id} p={edit} onClose={() => setEdit(null)} onSaved={q.reload} />}
    </section>
  )
}

/** Expected executable name prefix per tool (docs/api/static.md §4); the server enforces it. */
const TOOL_PREFIX: Record<string, string> = { capa: "capa", floss: "floss", die: "diec", yara: "yara" }

const TOOL_STATUS_TEXT: Record<string, string> = {
  unconfigured: "not configured",
  configured: "configured, version not checked yet",
  ok: "ready",
  error: "error",
  changed: "the executable changed since it was configured; set it again",
  missing: "the executable is missing",
}

function ToolRow({ t, onSaved }: { t: Tool; onSaved: () => void }) {
  const [path, setPath] = useState(t.path ?? "")
  const [rulesDir, setRulesDir] = useState(t.rules_dir ?? "")
  const [editing, setEditing] = useState(false)
  const [job, setJob] = useState<Job | null>(null)
  const act = useAction()
  const prefix = TOOL_PREFIX[t.id]
  const fileName = path.trim().split("\\").pop() ?? ""
  const nameWarning =
    path.trim() && (!/\.exe$/i.test(fileName) || (prefix && !fileName.toLowerCase().startsWith(prefix)))
      ? `The file must be an .exe whose name starts with “${prefix ?? t.id}”.`
      : null
  return (
    <li className="grid gap-1.5 border-b px-3 py-2 last:border-b-0">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="font-medium">{t.name}</span>
        <Tag tone={t.available ? "ok" : t.status === "changed" || t.status === "missing" || t.status === "error" ? "high" : undefined}>{TOOL_STATUS_TEXT[t.status] ?? t.status}</Tag>
        {t.version && <span className="font-mono text-muted-foreground">{t.version}</span>}
        <span className="flex-1" />
        <Button variant="outline" size="sm" onClick={() => setEditing((v) => !v)}>
          {t.configured ? "Change path" : "Set path"}
        </Button>
        {t.configured && (
          <Button
            variant="outline"
            size="sm"
            disabled={act.busy}
            onClick={() =>
              act.run(async () => {
                await configureTool(t.id, { path: null })
                onSaved()
              })
            }
          >
            Remove
          </Button>
        )}
        <Button
          variant="outline"
          size="sm"
          disabled={act.busy || !t.configured}
          onClick={() =>
            act.run(async () => {
              setJob((await testTool(t.id)).job)
            })
          }
        >
          Check version
        </Button>
      </div>
      {t.description && <p className="text-[11px] text-muted-foreground">{t.description}</p>}
      {t.path && (
        <p className="text-[11px] text-muted-foreground">
          <CopyValue value={t.path} />
          {t.sha256 && <span className="font-mono"> · sha256 {t.sha256.slice(0, 12)}…</span>}
          {t.checked_at && ` · checked ${fmtTime(t.checked_at)}`}
        </p>
      )}
      {t.reason && <p className="text-[11px] text-muted-foreground">{t.reason}</p>}
      {t.limitations.map((l, i) => (
        <p key={i} className="text-[10px] text-muted-foreground">
          {l}
        </p>
      ))}
      {editing && (
        <form
          className="grid gap-2"
          onSubmit={(e) => {
            e.preventDefault()
            void act.run(async () => {
              await configureTool(t.id, t.requires_rules ? { path: path.trim(), rules_dir: rulesDir.trim() || null } : { path: path.trim() })
              setEditing(false)
              onSaved()
            })
          }}
        >
          <p className="text-[11px] text-muted-foreground">
            Absolute local path to the tool's .exe (name starting with “{prefix ?? t.id}”). It must be a regular PE file, not a link, not a registered
            artifact. Sentinel stores its hash and refuses to run it if it changes.
          </p>
          <Input aria-label={`${t.name} executable path`} value={path} onChange={(e) => setPath(e.target.value)} placeholder={`C:\\Tools\\${prefix ?? t.id}.exe`} className="w-full max-w-xl font-mono" spellCheck={false} />
          {t.requires_rules && (
            <Input aria-label={`${t.name} rules folder`} value={rulesDir} onChange={(e) => setRulesDir(e.target.value)} placeholder={"C:\\Rules\\local (folder with .yar files)"} className="w-full max-w-xl font-mono" spellCheck={false} />
          )}
          {nameWarning && <p className="text-xs text-med">{nameWarning}</p>}
          <div>
            <Button type="submit" variant="outline" size="sm" disabled={!path.trim() || act.busy || (t.requires_rules && !rulesDir.trim())}>
              Save
            </Button>
          </div>
        </form>
      )}
      {act.error && <ErrorNotice error={act.error} />}
      {job && <JobProgress key={job.id} job={job} title={`Check ${t.name}`} compact onDone={onSaved} onError={onSaved} />}
    </li>
  )
}

function ToolsSection() {
  const q = useV1Query("tools", (signal) => listTools({ signal }))
  const gate = featureGate(q, "Static analysis tools are not available", "static analysis")
  return (
    <section aria-labelledby="set-tools">
      <SectionTitle>
        <span id="set-tools">Static analysis tools</span>
      </SectionTitle>
      <p className="mb-2 max-w-3xl text-xs text-muted-foreground">
        Optional local tools for advanced static analysis. They run with fixed arguments, a private temp folder and resource limits on registered files.
        Sentinel never runs the file being analyzed.
      </p>
      {gate}
      {q.loading && !q.data && <Loading />}
      {q.data && (
        <ul className="rounded-lg border">
          {q.data.items.map((t) => (
            <ToolRow key={t.id} t={t} onSaved={q.reload} />
          ))}
          {!q.data.items.length && <Muted className="px-3">No optional tools are known to this build.</Muted>}
        </ul>
      )}
    </section>
  )
}

/** `GET /usage`: one row per provider HTTP call group. Unknown prices stay unknown (cost_complete=false). */
function UsageSection() {
  const [since, setSince] = useState("")
  const q = useV1Query(`usage:${since}`, (signal) => getUsage(since ? new Date(since + "T00:00:00").toISOString() : undefined, { signal }))
  const gate = featureGate(q, "AI usage is not available", "AI")
  const cost = (c: number | null, complete: boolean) => (c === null ? "unknown" : formatCost(c, true) + (complete ? "" : " + unknown"))
  return (
    <section aria-labelledby="set-usage">
      <SectionTitle>
        <span id="set-usage">AI usage</span>
        <label className="flex items-center gap-2 text-xs font-normal text-muted-foreground">
          Since
          <Input type="date" value={since} onChange={(e) => setSince(e.target.value)} className="w-36" aria-label="Usage since date" />
        </label>
      </SectionTitle>
      {gate}
      {q.loading && !q.data && <Loading />}
      {q.data && (
        <div className="grid gap-2">
          <p className="text-xs">
            {q.data.totals.calls} call(s) · {formatTokens(q.data.totals.input_tokens)} in / {formatTokens(q.data.totals.output_tokens)} out · cost{" "}
            {cost(q.data.totals.cost, q.data.totals.cost_complete)} · {q.data.totals.failed_calls} failed · {q.data.totals.cache_hits} cache hit(s)
            {q.data.totals.unknown_price_calls > 0 && ` · ${q.data.totals.unknown_price_calls} call(s) with unknown price`}
          </p>
          {q.data.items.length > 0 && (
            <div className="overflow-hidden rounded-lg border">
              <Table className="table-fixed">
                <TableHeader className={headerClass}>
                  <TableRow className="hover:bg-transparent">
                    <PlainHead>Provider</PlainHead>
                    <PlainHead className="w-40">Model</PlainHead>
                    <PlainHead className="w-20">Where</PlainHead>
                    <PlainHead className="w-16">Calls</PlainHead>
                    <PlainHead className="w-36">Tokens in / out</PlainHead>
                    <PlainHead className="w-32">Cost</PlainHead>
                    <PlainHead className="w-16">Failed</PlainHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {q.data.items.map((r, i) => (
                    <TableRow key={i} className="[&>td]:px-2 [&>td]:py-1.5">
                      <TableCell className="truncate">{r.provider_name ?? r.provider_id ?? "?"}</TableCell>
                      <TableCell className="truncate font-mono">{r.model ?? "-"}</TableCell>
                      <TableCell>{r.locality ?? "-"}</TableCell>
                      <TableCell className="tnum font-mono">{r.calls}</TableCell>
                      <TableCell className="tnum font-mono">
                        {formatTokens(r.input_tokens)} / {formatTokens(r.output_tokens)}
                      </TableCell>
                      <TableCell>{cost(r.cost, r.cost_complete)}</TableCell>
                      <TableCell className="tnum font-mono">{r.failed_calls}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
          {q.data.limitations.map((l, i) => (
            <p key={i} className="text-[11px] text-muted-foreground">
              {l}
            </p>
          ))}
        </div>
      )}
    </section>
  )
}

function FeaturesSection() {
  const q = useV1Query("features", (signal) => getFeatures({ signal }))
  return (
    <section aria-labelledby="set-features">
      <SectionTitle>
        <span id="set-features">Capabilities</span>
      </SectionTitle>
      {q.error && <ErrorNotice error={q.error} onRetry={q.reload} />}
      {q.loading && !q.data && <Loading />}
      {q.data && (
        <details className="rounded-lg border px-3 py-2">
          <summary className="cursor-pointer text-xs">Features and actions reported by the server</summary>
          <ul className="mt-2 grid gap-1 text-xs">
            {Object.entries(q.data.features).map(([name, f]) => (
              <li key={name} className="flex flex-wrap items-center gap-2">
                <Tag tone={f.available && f.enabled ? "ok" : undefined}>{f.available ? (f.enabled ? "on" : "off") : "unavailable"}</Tag>
                <span className="font-mono">{name}</span>
                {f.reason && <span className="text-muted-foreground">{f.reason}</span>}
              </li>
            ))}
            {q.data.actions.map((a) => (
              <li key={a.name} className="flex flex-wrap items-center gap-2">
                <Tag tone={a.enabled ? undefined : "med"}>{a.locked ? "locked" : a.enabled ? "enabled" : "disabled"}</Tag>
                <span className="font-mono">{a.name}</span>
                <span className="text-muted-foreground">{a.requires_approval ? "needs approval" : "no approval"}</span>
                {a.reason && <span className="text-muted-foreground">· {a.reason}</span>}
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  )
}

export function SettingsView() {
  return (
    <div className="h-full overflow-auto px-6 pt-5 pb-10">
      <PageTitle title="Settings">
        Network access, the autonomous agent, the MCP server, AI providers, intelligence sources and optional local tools for investigations. Live monitoring is not affected.
      </PageTitle>
      <NetworkSection />
      <AgentSection />
      <McpSection />
      <AiProvidersSection />
      <IntelSection />
      <UsageSection />
      <ToolsSection />
      <GhidraSection />
      <FeaturesSection />
    </div>
  )
}
