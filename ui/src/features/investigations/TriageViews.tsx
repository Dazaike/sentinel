import { useMemo, useState, type ReactNode } from "react"
import { ArrowDown01Icon, ArrowUp01Icon, RefreshIcon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, rowClass } from "@/components/common"
import { SevBadge } from "@/components/sev"
import { JobProgress } from "@/features/analysis/JobProgress"
import { CopyValue, ErrorNotice, Limitations, Loading, Muted, nativeSelectClass, Pager, Tag } from "@/features/shared/kit"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { isTerminal } from "@/lib/v1/jobs"
import { listFolderFiles, listSearchHits, runTriage } from "@/lib/v1/api"
import { FILE_BANDS, FILE_KINDS, HIT_SOURCES, type Evidence, type FileBand, type FileSort, type FolderFile, type Investigation, type SearchHit } from "@/lib/v1/types"
import { cn } from "@/lib/utils"
import { asRecord, scalarText } from "./evidence"
import { BAND_LABEL, BAND_TONE, FILE_KIND_LABEL, FILE_STATUS_LABEL, fmtBytes, SOURCE_INFO } from "./triage"
import { RowActions } from "./TriageActions"
import { usePollWhileRunning, useStableJob } from "./triageHooks"

const ENTER = "motion-safe:animate-in motion-safe:fade-in-0 motion-safe:slide-in-from-bottom-1 motion-safe:duration-200"
const SHOWN_PER_SOURCE = 8
const FILE_PAGE = 50

function Section({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <section aria-label={title} className="rounded-lg border px-3.5 py-3">
      <h3 className="mb-2 flex flex-wrap items-center gap-2 text-xs font-medium">
        {title}
        <span className="flex-1" />
        {aside}
      </h3>
      {children}
    </section>
  )
}

/** The latest evidence row of `kind` (the summary written when a search or scan finishes). */
function latestOf(evidence: Evidence[], kind: string) {
  return [...evidence].filter((e) => e.kind === kind && !e.superseded_by).sort((a, b) => (a.created_at < b.created_at ? 1 : -1))[0] ?? null
}

function RunAgain({ id, running, onStarted }: { id: string; running: boolean; onStarted: () => void }) {
  const act = useAction()
  return (
    <>
      <Button
        variant="outline"
        size="sm"
        disabled={running || act.busy}
        onClick={() =>
          void act.run(async () => {
            await runTriage(id)
            onStarted()
          })
        }
      >
        <Icon icon={RefreshIcon} className="size-3" />
        Run again
      </Button>
      {act.error && <ErrorNotice error={act.error} />}
    </>
  )
}

// ---------------------------------------------------------------- search

function HitRow({ hit }: { hit: SearchHit }) {
  return (
    <li className="grid gap-1 rounded-md border px-2.5 py-2">
      <div className="flex flex-wrap items-center gap-2">
        {hit.severity && <SevBadge sev={hit.severity} />}
        <span className="min-w-0 flex-1 text-xs font-medium break-all">{hit.title}</span>
        {hit.matched.length > 0 && (
          <span className="flex flex-wrap gap-1" aria-label="Matched">
            {hit.matched.map((m, i) => (
              <Tag key={i}>{m}</Tag>
            ))}
          </span>
        )}
      </div>
      {hit.detail && <p className="text-[11px] break-words text-muted-foreground">{hit.detail}</p>}
      <RowActions item={hit} label={hit.title} />
    </li>
  )
}

function SourceGroup({ source, hits, count }: { source: (typeof HIT_SOURCES)[number]; hits: SearchHit[]; count: number }) {
  const [all, setAll] = useState(false)
  const info = SOURCE_INFO[source]
  const shown = all ? hits : hits.slice(0, SHOWN_PER_SOURCE)
  return (
    <div className={cn("grid gap-1.5", ENTER)}>
      <h4 className="flex items-center gap-2 text-xs font-medium">
        <Icon icon={info.icon} className="size-3.5 text-muted-foreground" />
        {info.title}
        <Tag>{count}</Tag>
      </h4>
      <p className="text-[11px] text-muted-foreground">{info.hint}</p>
      <ul className="grid gap-1.5">
        {shown.map((h) => (
          <HitRow key={h.id} hit={h} />
        ))}
      </ul>
      {hits.length > SHOWN_PER_SOURCE && (
        <Button variant="ghost" size="sm" className="justify-self-start" onClick={() => setAll(!all)}>
          {all ? "Show fewer" : `Show all ${hits.length} loaded`}
        </Button>
      )}
    </div>
  )
}

/** "What we found" for a search investigation: hits grouped by where they came from, with live progress while the search runs. */
export function SearchResults({ inv, evidence, onChanged }: { inv: Investigation; evidence: Evidence[]; onChanged: () => void }) {
  const hits = useV1Query(`hits:${inv.id}`, (signal) => listSearchHits(inv.id, { limit: 200 }, { signal }))
  const job = hits.data?.job ?? null
  const stable = useStableJob(job)
  usePollWhileRunning(job, hits.reload)
  const running = job !== null && !isTerminal(job.state)
  const items = hits.data?.items ?? []
  const groups = useMemo(() => {
    const all = hits.data?.items ?? []
    return HIT_SOURCES.map((s) => ({ source: s, hits: all.filter((h) => h.source === s) })).filter((g) => g.hits.length)
  }, [hits.data])
  const summary = asRecord(latestOf(evidence, "observation.search_summary")?.data)
  const terms = Array.isArray(summary?.terms) ? summary.terms.flatMap((t) => scalarText(asRecord(t)?.value) ?? []) : []
  const limits = latestOf(evidence, "observation.search_summary")?.limitations ?? []
  const counts = hits.data?.source_counts ?? {}
  return (
    <Section title="What we found" aside={<RunAgain id={inv.id} running={running} onStarted={() => { hits.reload(); onChanged() }} />}>
      <p className="mb-2 text-[11px] text-muted-foreground">
        Sentinel matched your question against the data it has: running programs, network connections, saved scan results, files it knows and file names. It
        did not search the internet, open any file or run anything. Each result is a lead to follow, not a finding.
      </p>
      {stable && <JobProgress job={stable} title="Searching" compact onDone={() => { hits.reload(); onChanged() }} />}
      {terms.length > 0 && (
        <p className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
          Looked for:
          {terms.map((t, i) => (
            <Tag key={i} className="text-foreground">
              {t}
            </Tag>
          ))}
        </p>
      )}
      {hits.error && <ErrorNotice error={hits.error} onRetry={hits.reload} className="mt-2" />}
      {hits.loading && !hits.data && <Loading label="Loading results…" />}
      {hits.data && !job && !items.length && <Muted className="mt-2">No search has run for this question yet. Use “Run again” to start one.</Muted>}
      <div className="mt-3 grid gap-4">
        {groups.map((g) => (
          <SourceGroup key={g.source} source={g.source} hits={g.hits} count={counts[g.source] ?? g.hits.length} />
        ))}
      </div>
      {hits.data && job && !running && !items.length && (
        <p className="mt-2 text-xs">
          Nothing matched. That does not mean the thing is absent or safe: only the places listed below were looked at.
        </p>
      )}
      <Limitations items={[...limits, ...(hits.data?.limitations ?? [])]} className="mt-3" />
    </Section>
  )
}

// ---------------------------------------------------------------- folder

type Order = "asc" | "desc"

function SortButton({ label, col, sort, order, onSort }: { label: string; col: FileSort; sort: FileSort; order: Order; onSort: (c: FileSort) => void }) {
  const active = sort === col
  return (
    <TableHead aria-sort={active ? (order === "asc" ? "ascending" : "descending") : "none"} className="px-2">
      <button type="button" className="inline-flex items-center gap-1 text-xs hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/40 focus-visible:outline-none" onClick={() => onSort(col)}>
        {label}
        {active && <Icon icon={order === "asc" ? ArrowUp01Icon : ArrowDown01Icon} className="size-3" />}
      </button>
    </TableHead>
  )
}

function FileDetails({ f }: { f: FolderFile }) {
  return (
    <div className="grid gap-2 py-1">
      {f.factors.length > 0 ? (
        <ul className="grid gap-1" aria-label="Why this file ranks here">
          {f.factors.map((x) => (
            <li key={x.id} className="flex items-start gap-2 text-xs">
              <Tag tone="info">+{x.points}</Tag>
              <span className="break-words">{x.label}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-xs text-muted-foreground">No factor applied. That means nothing in what was examined stood out, which is not the same as clean.</p>
      )}
      {f.note && <p className="text-[11px] break-words text-muted-foreground">{f.note}</p>}
      <dl className="grid gap-1 text-[11px]">
        <div className="flex gap-2">
          <dt className="w-16 shrink-0 text-muted-foreground">Path</dt>
          <dd className="min-w-0 break-all">
            <CopyValue value={f.path} />
          </dd>
        </div>
        {f.sha256 && (
          <div className="flex gap-2">
            <dt className="w-16 shrink-0 text-muted-foreground">SHA-256</dt>
            <dd className="min-w-0">
              <CopyValue value={f.sha256} />
            </dd>
          </div>
        )}
        {f.modified && (
          <div className="flex gap-2">
            <dt className="w-16 shrink-0 text-muted-foreground">Modified</dt>
            <dd>{fmtTime(f.modified)}</dd>
          </div>
        )}
      </dl>
    </div>
  )
}

/** Ranked, sortable table of the files of a folder scan, with live progress while the scan runs. */
export function FolderResults({ inv, evidence, onChanged }: { inv: Investigation; evidence: Evidence[]; onChanged: () => void }) {
  const [sort, setSort] = useState<FileSort>("score")
  const [order, setOrder] = useState<Order>("desc")
  const [kind, setKind] = useState("")
  const [band, setBand] = useState<FileBand | "">("")
  const [offset, setOffset] = useState(0)
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set())
  const files = useV1Query(`files:${inv.id}:${sort}:${order}:${kind}:${band}:${offset}`, (signal) =>
    listFolderFiles(inv.id, { sort, order, kind: kind || undefined, band: band || undefined, limit: FILE_PAGE, offset }, { signal }),
  )
  const job = files.data?.job ?? null
  const stable = useStableJob(job)
  usePollWhileRunning(job, files.reload)
  const running = job !== null && !isTerminal(job.state)
  const scan = latestOf(evidence, "observation.folder_scan")
  const bandCounts = files.data?.band_counts ?? {}
  const onSort = (c: FileSort) => {
    setOffset(0)
    if (c === sort) setOrder(order === "asc" ? "desc" : "asc")
    else {
      setSort(c)
      setOrder(c === "score" || c === "size" ? "desc" : "asc")
    }
  }
  const toggle = (id: string) => setOpen((s) => (s.has(id) ? new Set([...s].filter((x) => x !== id)) : new Set([...s, id])))
  const total = Object.values(bandCounts).reduce((a, b) => a + b, 0)
  return (
    <Section title="Files in this folder" aside={<RunAgain id={inv.id} running={running} onStarted={() => { files.reload(); onChanged() }} />}>
      <p className="mb-2 text-[11px] text-muted-foreground">
        Sentinel listed the files, worked out what each one is, fingerprinted programs and scripts, and read the bytes of Windows programs to see what they are
        made of. Nothing was run. Files are ranked by explicit factors you can open; the ranking is for deciding what to look at first, not a verdict.
      </p>
      {stable && <JobProgress job={stable} title="Scanning folder" compact onDone={() => { files.reload(); onChanged() }} />}
      {files.error && <ErrorNotice error={files.error} onRetry={files.reload} className="mt-2" />}
      {files.loading && !files.data && <Loading label="Loading files…" />}
      {files.data && (
        <>
          <div className="mt-2 flex flex-wrap items-center gap-2 text-xs">
            <span className="text-muted-foreground">{total} file(s)</span>
            {FILE_BANDS.map((b) => (
              <button
                key={b}
                type="button"
                aria-pressed={band === b}
                disabled={!bandCounts[b]}
                className={cn("rounded-sm outline-none focus-visible:ring-2 focus-visible:ring-ring/40 disabled:opacity-40", band === b && "ring-1 ring-ring")}
                onClick={() => {
                  setOffset(0)
                  setBand(band === b ? "" : b)
                }}
              >
                <Tag tone={BAND_TONE[b]}>
                  {BAND_LABEL[b]} {bandCounts[b] ?? 0}
                </Tag>
              </button>
            ))}
            <select
              aria-label="Filter by file type"
              className={nativeSelectClass}
              value={kind}
              onChange={(e) => {
                setOffset(0)
                setKind(e.target.value)
              }}
            >
              <option value="">All types</option>
              {FILE_KINDS.map((k) => (
                <option key={k} value={k}>
                  {FILE_KIND_LABEL[k]}
                </option>
              ))}
            </select>
          </div>
          <Table className="mt-2 table-fixed" containerClassName="overflow-visible">
            <TableHeader className={headerClass}>
              <TableRow className="hover:bg-transparent">
                <SortButton label="Rank" col="score" sort={sort} order={order} onSort={onSort} />
                <SortButton label="File" col="name" sort={sort} order={order} onSort={onSort} />
                <SortButton label="Type" col="kind" sort={sort} order={order} onSort={onSort} />
                <SortButton label="Size" col="size" sort={sort} order={order} onSort={onSort} />
                <TableHead className="px-2 text-xs">What was done</TableHead>
                <TableHead className="px-2 text-xs">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {files.data.items.map((f) => (
                <FileRow key={f.id} f={f} open={open.has(f.id)} onToggle={() => toggle(f.id)} />
              ))}
            </TableBody>
          </Table>
          {!files.data.items.length && <Muted className="mt-2">{running ? "Nothing listed yet…" : "No files match."}</Muted>}
          <Pager offset={offset} limit={FILE_PAGE} total={files.data.page.total} count={files.data.items.length} onOffset={setOffset} label="files" />
        </>
      )}
      <Limitations items={[...(scan?.limitations ?? []), ...(files.data?.limitations ?? [])]} className="mt-3" />
    </Section>
  )
}

function FileRow({ f, open, onToggle }: { f: FolderFile; open: boolean; onToggle: () => void }) {
  return (
    <>
      <TableRow
        tabIndex={0}
        aria-expanded={open}
        className={rowClass + " align-top outline-none focus-visible:bg-muted/50"}
        onClick={onToggle}
        onKeyDown={(e) => {
          if (e.target !== e.currentTarget) return
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault()
            onToggle()
          }
        }}
      >
        <TableCell className="w-28">
          <div className="flex flex-col gap-0.5">
            <Tag tone={BAND_TONE[f.band]}>{BAND_LABEL[f.band]}</Tag>
            <span className="tnum font-mono text-[10px] text-muted-foreground">score {f.score}</span>
          </div>
        </TableCell>
        <TableCell className="min-w-0">
          <div className="truncate text-xs font-medium" title={f.name}>
            {f.name}
          </div>
          <div className="truncate text-[11px] text-muted-foreground" title={f.rel_path}>
            {f.rel_path}
          </div>
        </TableCell>
        <TableCell className="w-28 text-xs">{FILE_KIND_LABEL[f.kind]}</TableCell>
        <TableCell className="tnum w-20 text-xs">{fmtBytes(f.size)}</TableCell>
        <TableCell className="text-[11px] text-muted-foreground">
          {FILE_STATUS_LABEL[f.status] ?? f.status}
          {f.factors.length > 0 && <span> · {f.factors.length} factor(s)</span>}
        </TableCell>
        <TableCell className="w-64">
          <RowActions item={{ target: { type: "file", path: f.path }, artifact_id: f.artifact_id, file_path: f.path }} label={f.name} />
        </TableCell>
      </TableRow>
      {open && (
        <TableRow className="hover:bg-transparent">
          <TableCell colSpan={6} className="bg-muted/20 px-4">
            <FileDetails f={f} />
          </TableCell>
        </TableRow>
      )}
    </>
  )
}
