import { useEffect, useRef, useState, type DragEvent, type KeyboardEvent, type ReactNode } from "react"
import { Add01Icon, Cancel01Icon, File01Icon, FolderOpenIcon, Search01Icon, Upload01Icon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Spinner } from "@/components/ui/spinner"
import { Icon, ToggleLabel } from "@/components/common"
import { CopyValue, ErrorNotice, Field, Tag, textareaClass, nativeSelectClass } from "@/features/shared/kit"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/features/shared/layout"
import type { NewInvestigationMode } from "@/features/shared/nav"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { createInvestigation, listInvestigations, previewTerms, startFolder, startSearch, startStatic, uploadArtifact } from "@/lib/v1/api"
import type { Artifact } from "@/lib/v1/types"
import { cn } from "@/lib/utils"
import { FILE_KIND_LABEL, fmtBytes } from "./triage"

export interface NewInvestigationInitial {
  mode?: NewInvestigationMode
  query?: string
  path?: string
}

const ENTER = "motion-safe:animate-in motion-safe:fade-in-0 motion-safe:slide-in-from-bottom-1 motion-safe:duration-200"
const EXAMPLES = ["Is chrome_update.exe safe?", "What is connecting to 185.x.x.x?", "Is anything running from a Temp folder?", "What is C:\\Windows\\Temp\\setup.exe?"]
const ABSOLUTE = /^[A-Za-z]:\\/
const MAX_UPLOAD = 256 * 1024 * 1024
const MAX_SCOPES = 5
const FILE_COUNTS = [100, 500, 1000, 2000]

function Explainer({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="rounded-lg border bg-muted/20 px-3 py-2.5 text-[11px] text-muted-foreground">
      <div className="mb-1 text-xs font-medium text-foreground">{title}</div>
      {children}
    </div>
  )
}

// ---------------------------------------------------------------- ask

function AskTab({ initialQuery, onCreated }: { initialQuery: string; onCreated: (id: string) => void }) {
  const [query, setQuery] = useState(initialQuery)
  const [scopes, setScopes] = useState<string[]>([])
  const [scope, setScope] = useState("")
  const [scopeError, setScopeError] = useState<string | null>(null)
  const [debounced, setDebounced] = useState(initialQuery.trim())
  const act = useAction()
  useEffect(() => {
    const t = setTimeout(() => setDebounced(query.trim()), 400)
    return () => clearTimeout(t)
  }, [query])
  const terms = useV1Query(debounced.length >= 3 ? `terms:${debounced}` : null, (signal) => previewTerms(debounced, { signal }))
  const addScope = () => {
    const p = scope.trim().replace(/[\\/]+$/, "")
    if (!ABSOLUTE.test(p)) return setScopeError("Enter a full folder path such as C:\\Users\\you\\Downloads.")
    if (scopes.length >= MAX_SCOPES) return setScopeError(`At most ${MAX_SCOPES} folders.`)
    if (!scopes.includes(p)) setScopes([...scopes, p])
    setScope("")
    setScopeError(null)
  }
  const ready = query.trim().length > 0
  return (
    <form
      className="grid gap-3"
      onSubmit={(e) => {
        e.preventDefault()
        if (!ready) return
        void act.run(async () => onCreated((await startSearch({ query: query.trim(), scopes: scopes.length ? scopes : undefined })).investigation.id))
      }}
    >
      <Field label="What do you want to know?" hint="Type it the way you would ask a person. Names of files, programs, addresses, folders and fingerprints (SHA-256) work best.">
        {(id) => (
          <textarea
            id={id}
            className={cn(textareaClass, "min-h-20")}
            value={query}
            maxLength={500}
            autoFocus
            placeholder="For example: Is chrome_update.exe safe?"
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e: KeyboardEvent<HTMLTextAreaElement>) => {
              if (e.key === "Enter" && (e.ctrlKey || e.metaKey) && ready) e.currentTarget.form?.requestSubmit()
            }}
          />
        )}
      </Field>
      <div className="flex flex-wrap items-center gap-1.5" aria-label="Examples">
        <span className="text-[11px] text-muted-foreground">Try:</span>
        {EXAMPLES.map((x) => (
          <button
            key={x}
            type="button"
            className="rounded-full border px-2 py-0.5 text-[11px] text-muted-foreground outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/40"
            onClick={() => setQuery(x)}
          >
            {x}
          </button>
        ))}
      </div>
      {terms.data && terms.data.terms.length > 0 && (
        <p className={cn("flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground", ENTER)} aria-live="polite">
          Sentinel will look for:
          {terms.data.terms.map((t, i) => (
            <Tag key={i} className="text-foreground" >
              {t.value}
            </Tag>
          ))}
        </p>
      )}
      {terms.data && terms.data.terms.length === 0 && <p className="text-[11px] text-med">No specific name, address or file was found in that question. Add one, such as a file name.</p>}
      <details className="rounded-lg border px-3 py-2">
        <summary className="cursor-pointer text-xs font-medium">Advanced: where to look</summary>
        <div className="mt-2 grid gap-2 text-[11px] text-muted-foreground">
          <p>
            Running programs, connections, saved scans and files Sentinel already knows are always checked. File <em>names</em> are looked up in the Temp folder,
            Downloads, Desktop, Public, ProgramData and AppData unless you choose folders here. Only names are checked; file contents are never opened.
          </p>
          <ul className="grid gap-1" aria-label="Chosen folders">
            {scopes.map((s) => (
              <li key={s} className="flex items-center gap-2 rounded-md border px-2 py-1">
                <span className="min-w-0 flex-1 font-mono break-all text-foreground">{s}</span>
                <Button type="button" variant="ghost" size="icon-sm" aria-label={`Remove ${s}`} onClick={() => setScopes(scopes.filter((x) => x !== s))}>
                  <Icon icon={Cancel01Icon} className="size-3" />
                </Button>
              </li>
            ))}
          </ul>
          <div className="flex gap-2">
            <Input
              aria-label="Folder to look in"
              className="flex-1 font-mono"
              placeholder="C:\Users\you\Downloads"
              value={scope}
              onChange={(e) => setScope(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault()
                  addScope()
                }
              }}
            />
            <Button type="button" variant="outline" onClick={addScope} disabled={!scope.trim()}>
              <Icon icon={Add01Icon} className="size-3" />
              Add
            </Button>
          </div>
          {scopeError && <p className="text-high">{scopeError}</p>}
        </div>
      </details>
      <Explainer title="What this does">
        Sentinel does not guess or browse the web. It matches your words against what it already has on this PC and shows every match, grouped by where it came
        from. Then you can click a result to investigate it, or ask the AI to explain what was found. Nothing is run or sent anywhere.
      </Explainer>
      {act.error && <ErrorNotice error={act.error} />}
      <div className="flex justify-end">
        <Button type="submit" disabled={!ready || act.busy}>
          {act.busy ? <Spinner className="size-3.5" /> : <Icon icon={Search01Icon} className="size-3.5" />}
          Search
        </Button>
      </div>
    </form>
  )
}

// ---------------------------------------------------------------- folder

function FolderTab({ initialPath, onCreated }: { initialPath: string; onCreated: (id: string) => void }) {
  const [path, setPath] = useState(initialPath)
  const [recursive, setRecursive] = useState(true)
  const [maxFiles, setMaxFiles] = useState(500)
  const act = useAction()
  const recent = useV1Query("recent-folders", (signal) => listInvestigations({ target_type: "folder", limit: 8 }, { signal }))
  const recentPaths = [...new Set((recent.data?.items ?? []).map((i) => i.target.label.replace(/^Folder: /, "")))].slice(0, 5)
  const p = path.trim().replace(/[\\/]+$/, "")
  const valid = ABSOLUTE.test(p)
  return (
    <form
      className="grid gap-3"
      onSubmit={(e) => {
        e.preventDefault()
        if (!valid) return
        void act.run(async () => onCreated((await startFolder({ path: p, recursive, max_files: maxFiles })).investigation.id))
      }}
    >
      <Field label="Folder to scan" hint={path && !valid ? "Enter a full folder path such as C:\\Users\\you\\Downloads." : "A folder on this PC. Drive roots and network paths are not accepted."}>
        {(id) => (
          <Input id={id} className="font-mono" value={path} placeholder="C:\Users\you\Downloads" onChange={(e) => setPath(e.target.value)} spellCheck={false} autoComplete="off" />
        )}
      </Field>
      {recentPaths.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5" aria-label="Recent folders">
          <span className="text-[11px] text-muted-foreground">Recent:</span>
          {recentPaths.map((r) => (
            <button
              key={r}
              type="button"
              className="max-w-full truncate rounded-full border px-2 py-0.5 font-mono text-[11px] text-muted-foreground outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/40"
              title={r}
              onClick={() => setPath(r)}
            >
              {r}
            </button>
          ))}
        </div>
      )}
      <div className="flex flex-wrap items-center gap-4">
        <ToggleLabel checked={recursive} onChange={setRecursive}>
          Include subfolders
        </ToggleLabel>
        <Field label="Look at up to" className="grid-flow-col items-center gap-2">
          {(id) => (
            <select id={id} className={nativeSelectClass} value={maxFiles} onChange={(e) => setMaxFiles(Number(e.target.value))}>
              {FILE_COUNTS.map((n) => (
                <option key={n} value={n}>
                  {n} files
                </option>
              ))}
            </select>
          )}
        </Field>
      </div>
      <Explainer title="What happens when you scan a folder">
        <ol className="grid list-decimal gap-0.5 pl-4">
          <li>Sentinel lists the files (links and shortcuts to other places are skipped, not followed).</li>
          <li>It works out what each file is: Windows program, script, archive or other.</li>
          <li>Programs and scripts get a fingerprint (SHA-256). Windows programs are read, never run, to see how they are built and what they can do.</li>
          <li>Files are ranked by clear, listed reasons (for example unsigned, packed, or hiding as a document) so you know where to look first.</li>
        </ol>
        <p className="mt-1.5 font-medium text-foreground">Nothing in the folder is executed. “Nothing stood out” does not mean a file is clean.</p>
      </Explainer>
      {act.error && <ErrorNotice error={act.error} />}
      <div className="flex justify-end">
        <Button type="submit" disabled={!valid || act.busy}>
          {act.busy ? <Spinner className="size-3.5" /> : <Icon icon={FolderOpenIcon} className="size-3.5" />}
          Scan folder
        </Button>
      </div>
    </form>
  )
}

// ---------------------------------------------------------------- file

function FileTab({ onCreated }: { onCreated: (id: string) => void }) {
  const input = useRef<HTMLInputElement>(null)
  const [over, setOver] = useState(false)
  const [art, setArt] = useState<Artifact | null>(null)
  const [runStatic, setRunStatic] = useState(true)
  const [created, setCreated] = useState<string | null>(null)
  const [tooBig, setTooBig] = useState<string | null>(null)
  const up = useAction()
  const go = useAction()

  const take = (f: File | undefined) => {
    if (!f) return
    setArt(null)
    setCreated(null)
    if (f.size > MAX_UPLOAD) return setTooBig(`${f.name} is ${fmtBytes(f.size)}; the limit is ${fmtBytes(MAX_UPLOAD)}.`)
    setTooBig(null)
    void up.run(async () => setArt(await uploadArtifact(f)))
  }
  const onDrop = (e: DragEvent) => {
    e.preventDefault()
    setOver(false)
    take(e.dataTransfer.files[0])
  }
  const start = () =>
    void go.run(async () => {
      if (!art) return
      const inv = await createInvestigation({ type: "artifact", artifact_id: art.id })
      setCreated(inv.id)
      if (runStatic) await startStatic({ artifact_id: art.id, level: "basic", investigation_id: inv.id })
      onCreated(inv.id)
    })

  return (
    <div className="grid gap-3">
      <div
        role="button"
        tabIndex={0}
        aria-label="Choose a file to check, or drop it here"
        className={cn(
          "grid min-h-36 cursor-pointer place-items-center gap-1 rounded-xl border-2 border-dashed px-4 py-6 text-center outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring/40 motion-reduce:transition-none",
          over ? "border-ring bg-ring/5" : "border-border hover:bg-muted/30",
        )}
        onClick={() => input.current?.click()}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault()
            input.current?.click()
          }
        }}
        onDragEnter={(e) => {
          e.preventDefault()
          setOver(true)
        }}
        onDragOver={(e) => {
          e.preventDefault()
          setOver(true)
        }}
        onDragLeave={() => setOver(false)}
        onDrop={onDrop}
      >
        <div className="grid justify-items-center gap-1">
          {up.busy ? <Spinner className="size-6" /> : <Icon icon={Upload01Icon} className="size-6 text-muted-foreground" />}
          <p className="text-sm font-medium">{up.busy ? "Copying and fingerprinting…" : "Drop a file here, or click to choose one"}</p>
          <p className="text-[11px] text-muted-foreground">A program (.exe, .dll), a script (.ps1, .bat, .js, .vbs) or any other file. Press Enter to open the file picker.</p>
        </div>
        <input ref={input} type="file" tabIndex={-1} aria-hidden="true" className="sr-only" onChange={(e) => { take(e.target.files?.[0]); e.target.value = "" }} />
      </div>
      {tooBig && <p className="text-xs text-high">{tooBig}</p>}
      {up.error && <ErrorNotice error={up.error} />}
      {art && (
        <div className={cn("grid gap-2 rounded-lg border px-3 py-2.5", ENTER)} aria-label="Uploaded file">
          <div className="flex flex-wrap items-center gap-2">
            <Icon icon={File01Icon} className="size-4 text-muted-foreground" />
            <span className="min-w-0 flex-1 text-xs font-medium break-all">{art.display_name}</span>
            <Tag>{FILE_KIND_LABEL[art.format] ?? art.format}</Tag>
            <span className="tnum text-[11px] text-muted-foreground">{fmtBytes(art.size)}</span>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-[11px]">
            <span className="text-muted-foreground">SHA-256</span>
            <CopyValue value={art.sha256} />
          </div>
          <ToggleLabel checked={runStatic} onChange={setRunStatic}>
            Also run basic static analysis (reads the file's bytes; the file is not run)
          </ToggleLabel>
          {go.error && <ErrorNotice error={go.error} />}
          <div className="flex flex-wrap justify-end gap-2">
            {created && (
              <Button variant="outline" onClick={() => onCreated(created)}>
                Open the investigation anyway
              </Button>
            )}
            <Button disabled={go.busy} onClick={start} autoFocus>
              {go.busy && <Spinner className="size-3.5" />}
              Start investigation
            </Button>
          </div>
        </div>
      )}
      <Explainer title="What happens to the file">
        It is copied into Sentinel's own upload folder and fingerprinted. Static analysis reads its bytes to list what it is made of, what it imports and whether it
        is signed. <span className="font-medium text-foreground">The file is never run.</span> It works even if the program is not running anywhere.
      </Explainer>
    </div>
  )
}

// ---------------------------------------------------------------- dialog

/**
 * "New investigation": ask about anything, scan a folder, or check a single file. Creates the investigation and hands its id
 * to `onCreated`; the caller opens it. Nothing the user provides here is executed.
 */
export function NewInvestigationDialog({
  open,
  onOpenChange,
  initial,
  onCreated,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  initial?: NewInvestigationInitial
  onCreated: (investigationId: string) => void
}) {
  const created = (id: string) => {
    onOpenChange(false)
    onCreated(id)
  }
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>New investigation</DialogTitle>
          <DialogDescription>Ask a question, scan a folder, or check one file. Nothing you give Sentinel is run.</DialogDescription>
        </DialogHeader>
        <Tabs defaultValue={initial?.mode ?? "ask"} className="grid gap-0">
          <TabsList aria-label="What to investigate" className="px-0">
            <TabsTrigger value="ask">Ask about anything</TabsTrigger>
            <TabsTrigger value="folder">Scan a folder</TabsTrigger>
            <TabsTrigger value="file">Check a file</TabsTrigger>
          </TabsList>
          <TabsContent value="ask" forceMount className="px-0 pt-3 pb-0">
            <AskTab initialQuery={initial?.query ?? ""} onCreated={created} />
          </TabsContent>
          <TabsContent value="folder" forceMount className="px-0 pt-3 pb-0">
            <FolderTab initialPath={initial?.path ?? ""} onCreated={created} />
          </TabsContent>
          <TabsContent value="file" forceMount className="px-0 pt-3 pb-0">
            <FileTab onCreated={created} />
          </TabsContent>
        </Tabs>
      </DialogContent>
    </Dialog>
  )
}
