import { useState, type FormEvent } from "react"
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
import { ErrorNotice, Field, Loading, LocalityTag, Muted, Tag, Unavailable } from "@/features/shared/kit"
import { useAction, useV1Query, type Query } from "@/features/shared/useV1"
import {
  configureIntelProvider,
  configureTool,
  deleteProvider,
  discoverModels,
  getFeatures,
  getSettings,
  listIntelProviders,
  listProviders,
  listTools,
  saveProvider,
  setSetting,
  testProvider,
  testTool,
  type ProviderInput,
} from "@/lib/v1/api"
import { formatCost } from "@/lib/v1/present"
import type { AiProvider, IntelProvider, Job, Tool } from "@/lib/v1/types"

const OUTBOUND = "network.outbound_enabled"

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

const num = (s: string): number | null => (s.trim() === "" || !Number.isFinite(Number(s)) ? null : Number(s))

function ProviderDialog({ initial, open, onOpenChange, onSaved }: { initial: AiProvider | null; open: boolean; onOpenChange: (o: boolean) => void; onSaved: () => void }) {
  const [name, setName] = useState(initial?.name ?? "")
  const [endpoint, setEndpoint] = useState("")
  const [model, setModel] = useState(initial?.default_model ?? "")
  const [inPrice, setInPrice] = useState(initial?.pricing.input_per_mtok?.toString() ?? "")
  const [outPrice, setOutPrice] = useState(initial?.pricing.output_per_mtok?.toString() ?? "")
  const [timeout, setTimeoutS] = useState(initial?.limits.timeout_s?.toString() ?? "120")
  const [maxOut, setMaxOut] = useState(initial?.limits.max_output_tokens?.toString() ?? "")
  const [enabled, setEnabled] = useState(initial?.enabled ?? true)
  // The key lives only in this component's state until submit; it is never written to any browser storage.
  const [apiKey, setApiKey] = useState("")
  const act = useAction()
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const body: ProviderInput = {
      ...(initial ? { id: initial.id } : {}),
      name: name.trim(),
      kind: "openai_compatible",
      ...(endpoint.trim() ? { endpoint: endpoint.trim() } : {}),
      enabled,
      default_model: model.trim() || null,
      pricing: { input_per_mtok: num(inPrice), output_per_mtok: num(outPrice), currency: "USD" },
      limits: { timeout_s: num(timeout), max_output_tokens: num(maxOut) },
      ...(apiKey ? { api_key: apiKey } : {}),
    }
    const r = await act.run(() => saveProvider(body))
    setApiKey("")
    if (r) {
      onSaved()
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
            hint={initial ? `Currently ${initial.endpoint_host || "unknown host"}. Leave blank to keep it.` : "e.g. http://127.0.0.1:11434/v1 for a local model server"}
          >
            {(id) => <Input id={id} value={endpoint} onChange={(e) => setEndpoint(e.target.value)} required={!initial} className="font-mono" spellCheck={false} />}
          </Field>
          <Field label="Default model">{(id) => <Input id={id} value={model} onChange={(e) => setModel(e.target.value)} className="font-mono" />}</Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Input price per 1M tokens (USD)" hint="Blank = unknown">
              {(id) => <Input id={id} inputMode="decimal" value={inPrice} onChange={(e) => setInPrice(e.target.value)} />}
            </Field>
            <Field label="Output price per 1M tokens (USD)" hint="Blank = unknown">
              {(id) => <Input id={id} inputMode="decimal" value={outPrice} onChange={(e) => setOutPrice(e.target.value)} />}
            </Field>
            <Field label="Timeout (s)">{(id) => <Input id={id} inputMode="numeric" value={timeout} onChange={(e) => setTimeoutS(e.target.value)} />}</Field>
            <Field label="Max output tokens">{(id) => <Input id={id} inputMode="numeric" value={maxOut} onChange={(e) => setMaxOut(e.target.value)} />}</Field>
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
          <label className="flex items-center gap-2 text-xs">
            <Switch checked={enabled} onCheckedChange={setEnabled} />
            Enabled
          </label>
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
  const [job, setJob] = useState<{ job: Job; title: string } | null>(null)
  const act = useAction()
  const gate = featureGate(q, "AI providers are not available", "AI")
  const remove = async (p: AiProvider) => {
    if (!(await confirm({ title: `Delete ${p.name}?`, description: "Its stored API key is deleted too.", action: "Delete", destructive: true }))) return
    await act.run(async () => {
      await deleteProvider(p.id)
      q.reload()
    })
  }
  const startJob = (title: string, fn: () => Promise<{ job: Job }>) =>
    act.run(async () => {
      const r = await fn()
      setJob({ job: r.job, title })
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
                  <TableCell className="truncate">
                    {p.name}
                    {!p.enabled && <span className="ml-1.5 text-[11px]">(disabled)</span>}
                  </TableCell>
                  <TableCell>
                    <LocalityTag locality={p.locality} />
                  </TableCell>
                  <TableCell className="truncate font-mono">{p.endpoint_host}</TableCell>
                  <TableCell className="truncate font-mono">{p.default_model ?? "-"}</TableCell>
                  <TableCell className="text-muted-foreground">
                    {formatCost(p.pricing.input_per_mtok, p.pricing.input_per_mtok !== null)} / {formatCost(p.pricing.output_per_mtok, p.pricing.output_per_mtok !== null)}
                  </TableCell>
                  <TableCell>{p.has_credential ? "stored" : "-"}</TableCell>
                  <TableCell>
                    <div className="flex flex-wrap justify-end gap-1">
                      <Button variant="outline" size="sm" disabled={act.busy} onClick={() => startJob(`Test ${p.name}`, () => testProvider(p.id))}>
                        Test
                      </Button>
                      <Button variant="outline" size="sm" disabled={act.busy} onClick={() => startJob(`Models of ${p.name}`, () => discoverModels(p.id))}>
                        Find models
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
      {job && (
        <div className="mt-2">
          <JobProgress key={job.job.id} job={job.job} title={job.title} onDone={() => q.reload()} />
        </div>
      )}
      {edit && (
        <ProviderDialog
          key={edit.n}
          initial={edit.p}
          open
          onOpenChange={(o) => !o && setEdit(null)}
          onSaved={() => q.reload()}
        />
      )}
    </section>
  )
}

function IntelDialog({ p, onClose, onSaved }: { p: IntelProvider; onClose: () => void; onSaved: () => void }) {
  const [enabled, setEnabled] = useState(p.enabled)
  const [apiKey, setApiKey] = useState("")
  const act = useAction()
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const r = await act.run(() => configureIntelProvider(p.id, { enabled, ...(apiKey ? { api_key: apiKey } : {}) }))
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
            Enabled
          </label>
          <Field label="API key" hint={p.has_credential ? "A key is stored. Leave blank to keep it." : "Stored protected by Windows for your account; never shown again."}>
            {(id) => <Input id={id} type="password" value={apiKey} onChange={(e) => setApiKey(e.target.value)} autoComplete="new-password" spellCheck={false} />}
          </Field>
          {act.error && <ErrorNotice error={act.error} />}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" disabled={act.busy}>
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
                <PlainHead className="w-24">State</PlainHead>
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
                  <TableCell className="truncate">{p.name}</TableCell>
                  <TableCell className="truncate text-muted-foreground">{p.indicator_types.join(", ")}</TableCell>
                  <TableCell>
                    <Tag tone={p.enabled && p.configured ? "ok" : undefined}>{!p.configured ? "not configured" : p.enabled ? "enabled" : "disabled"}</Tag>
                  </TableCell>
                  <TableCell>{p.has_credential ? "stored" : "-"}</TableCell>
                  <TableCell className="text-muted-foreground">{p.ttl_s === null ? "-" : `${Math.round(p.ttl_s / 3600)} h`}</TableCell>
                  <TableCell className="text-right">
                    <Button variant="outline" size="sm" onClick={() => setEdit(p)}>
                      Configure
                    </Button>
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

function ToolRow({ t, onSaved }: { t: Tool; onSaved: () => void }) {
  const [path, setPath] = useState("")
  const [editing, setEditing] = useState(false)
  const [job, setJob] = useState<Job | null>(null)
  const act = useAction()
  return (
    <li className="grid gap-1.5 border-b px-3 py-2 last:border-b-0">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="font-medium">{t.name}</span>
        <Tag tone={t.available ? "ok" : undefined}>{t.available ? "available" : t.configured ? "unavailable" : "not configured"}</Tag>
        {t.version && <span className="font-mono text-muted-foreground">{t.version}</span>}
        <span className="text-muted-foreground">{t.status}</span>
        <span className="flex-1" />
        <Button variant="outline" size="sm" onClick={() => setEditing((v) => !v)}>
          Set path
        </Button>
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
          Check
        </Button>
      </div>
      {t.reason && <p className="text-[11px] text-muted-foreground">{t.reason}</p>}
      {editing && (
        <form
          className="flex flex-wrap items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault()
            void act.run(async () => {
              await configureTool(t.id, path.trim())
              setEditing(false)
              onSaved()
            })
          }}
        >
          <Input aria-label={`${t.name} executable path`} value={path} onChange={(e) => setPath(e.target.value)} placeholder={"C:\\Tools\\tool.exe"} className="w-96 font-mono" spellCheck={false} />
          <Button type="submit" variant="outline" size="sm" disabled={!path.trim() || act.busy}>
            Save
          </Button>
        </form>
      )}
      {act.error && <ErrorNotice error={act.error} />}
      {job && <JobProgress key={job.id} job={job} title={`Check ${t.name}`} compact onDone={onSaved} />}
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
      <p className="mb-2 max-w-3xl text-xs text-muted-foreground">Optional local tools run with fixed arguments on registered files. Sentinel never runs the file being analyzed.</p>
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
      <PageTitle title="Settings">Network access, AI providers, intelligence sources and optional local tools for investigations. Live monitoring is not affected.</PageTitle>
      <NetworkSection />
      <AiProvidersSection />
      <IntelSection />
      <ToolsSection />
      <FeaturesSection />
    </div>
  )
}
