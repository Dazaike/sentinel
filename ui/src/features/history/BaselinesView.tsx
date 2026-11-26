/**
 * Known-good baselines and local watchlists (docs/api/history.md). A baseline is a comparison reference only: approving
 * it never trusts, allowlists, excludes or re-grades anything. Watchlists only record local hits.
 */
import { useState } from "react"
import { Add01Icon, RefreshIcon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PageTitle, PlainHead, rowClass, SectionTitle, ToggleLabel } from "@/components/common"
import { useDialogs } from "@/components/confirm"
import { DL, ErrorNotice, Field, H3, Limitations, Loading, Muted, nativeSelectClass, Pager, Tag, textareaClass, Unavailable } from "@/features/shared/kit"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { compareBaseline, createBaseline, createWatchlist, deleteWatchlist, listBaselineItems, listBaselines, listWatchHits, listWatchlists } from "@/lib/v1/api"
import { approveBaseline, requestBaselineApproval } from "@/lib/v1/approvals"
import { BASELINE_SCOPES, WATCH_KINDS, type Baseline, type BaselineComparison, type BaselineItem } from "@/lib/v1/types"
import { ServerApprovalButton } from "./ServerApproval"

const PAGE = 25

const attrText = (a: Record<string, unknown>) =>
  Object.entries(a)
    .filter(([, v]) => v !== null && v !== undefined && v !== "")
    .map(([k, v]) => `${k}: ${typeof v === "string" ? v : JSON.stringify(v)}`)
    .join(" · ")

const STALE_TEXT: Record<string, string> = {
  stale: "stale: its source was recorded in the window and nothing matched",
  unverifiable: "unverifiable: its source was not recorded in the window",
  not_observed: "not observed: no recorded observation carried this hash (weak signal)",
}

function ItemList({ items, empty }: { items: BaselineItem[]; empty: string }) {
  if (!items.length) return <Muted>{empty}</Muted>
  return (
    <ul className="grid gap-0.5 text-xs">
      {items.map((i) => (
        <li key={i.key} className="break-all">
          <Tag>{i.scope}</Tag> {i.label}
          {attrText(i.attrs) && <div className="pl-2 font-mono text-[10px] text-muted-foreground">{attrText(i.attrs)}</div>}
        </li>
      ))}
    </ul>
  )
}

export function BaselineComparisonView({ c }: { c: BaselineComparison }) {
  return (
    <div className="grid gap-1.5 rounded-lg border px-3 py-2.5 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">
          {c.baseline_name} v{c.baseline_version}
        </span>
        <Tag>{c.baseline_status}</Tag>
        <span className="text-muted-foreground">
          last {c.window_days} day(s) · {fmtTime(c.generated_at)}
        </span>
        {c.truncated && <Tag tone="med">truncated</Tag>}
      </div>
      <p>
        {Object.entries(c.counts)
          .map(([k, v]) => `${v} ${k.replace(/_/g, " ")}`)
          .join(" · ")}
      </p>
      <H3>Added ({c.added.length})</H3>
      <ItemList items={c.added} empty="Nothing new." />
      <H3>Removed ({c.removed.length})</H3>
      <p className="text-[11px] text-muted-foreground">Removed means not observed in the window; a program that simply was not running looks removed.</p>
      <ItemList items={c.removed} empty="Nothing missing." />
      <H3>Changed ({c.changed.length})</H3>
      {c.changed.length ? (
        <ul className="grid gap-1">
          {c.changed.map((x) => (
            <li key={x.key} className="break-all">
              <Tag>{x.scope}</Tag> {x.label}
              <ul className="pl-3 font-mono text-[11px] text-muted-foreground">
                {x.changes.map((ch, i) => (
                  <li key={i}>
                    {ch.field}: {ch.kind.replace(/_/g, " ")} {String(ch.before ?? "none")} → {String(ch.after ?? "none")}
                  </li>
                ))}
              </ul>
            </li>
          ))}
        </ul>
      ) : (
        <Muted>Nothing changed.</Muted>
      )}
      <H3>Not re-checked ({c.not_rechecked.length})</H3>
      <ItemList items={c.not_rechecked} empty="Every source ran since the baseline was created." />
      <H3>Stale exclusions ({c.stale_exclusions.length})</H3>
      {c.stale_exclusions.length ? (
        <ul className="grid gap-0.5">
          {c.stale_exclusions.map((x) => (
            <li key={`${x.type}:${x.id}`} className="break-all">
              <span className="font-mono">{x.kind ?? x.type}</span> {x.value === null ? "" : String(x.value)} · {STALE_TEXT[x.status] ?? x.status}
              {x.reason && <div className="text-[11px] text-muted-foreground">{x.reason}</div>}
            </li>
          ))}
        </ul>
      ) : (
        <Muted>No stale exclusions.</Muted>
      )}
      <p className="text-[11px] text-muted-foreground">
        Sources:{" "}
        {Object.entries(c.sources)
          .map(([k, v]) => `${k} ${typeof v === "string" ? fmtTime(v) : JSON.stringify(v)}`)
          .join(" · ") || "none recorded"}
      </p>
      {c.evidence_id && <p className="text-[11px] text-muted-foreground">Stored as evidence {c.evidence_id}.</p>}
      <Limitations items={c.limitations} />
    </div>
  )
}

function BaselineItems({ id }: { id: string }) {
  const [offset, setOffset] = useState(0)
  const r = useV1Query(`bli:${id}:${offset}`, (signal) => listBaselineItems(id, { limit: 50, offset }, { signal }))
  if (r.error) return <ErrorNotice error={r.error} onRetry={r.reload} />
  if (!r.data) return <Loading />
  return (
    <>
      <ItemList items={r.data.items} empty="The baseline has no items." />
      <Pager offset={offset} limit={50} total={r.data.page.total} count={r.data.items.length} onOffset={setOffset} label="items" />
    </>
  )
}

function BaselineDetail({ b, onChanged }: { b: Baseline; onChanged: () => void }) {
  const [windowDays, setWindowDays] = useState("7")
  const [investigationId, setInvestigationId] = useState("")
  const [cmp, setCmp] = useState<BaselineComparison | null>(null)
  const act = useAction()
  const w = Number(windowDays)
  return (
    <section aria-label={`Baseline ${b.name}`} className="grid gap-2 rounded-lg border px-3 py-2.5 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">
          {b.name} v{b.version}
        </span>
        <Tag tone={b.status === "approved" ? "ok" : undefined}>{b.status}</Tag>
        <span className="text-muted-foreground">{b.effect || "comparison reference only"}</span>
      </div>
      <DL
        rows={[
          ["Scope", b.scope.join(", ")],
          ["Window", `${b.window_days} day(s) of recordings`],
          ["Items", `${b.item_count} (${Object.entries(b.counts).map(([k, v]) => `${k} ${v}`).join(", ")})`],
          ["Digest", <span key="d" className="font-mono break-all">{b.digest}</span>],
          ["Created", fmtTime(b.created_at)],
          ["Approved", b.approved_at ? fmtTime(b.approved_at) : "not approved"],
          ["Trusted", b.trusted ? "the server reports trusted" : "no: never trusts, allowlists, excludes or re-grades"],
          ["Notes", b.notes || "none"],
        ]}
      />
      <Limitations items={b.limitations} />
      {b.status === "draft" && (
        <div>
          <ServerApprovalButton
            label="Approve baseline…"
            request={() => requestBaselineApproval(b.id)}
            title={`Approve baseline “${b.name}”?`}
            description="Approving makes this exact content (by digest) the comparison reference. It does not trust, allowlist or exclude anything, and changes no rule or severity."
            acknowledge="I reviewed the baseline items and want to approve this exact content."
            confirmLabel="Approve baseline"
            preview={() => <p className="text-xs">{b.item_count} items · digest <span className="font-mono">{b.digest.slice(0, 16)}…</span></p>}
            perform={async (_, approval, c) => {
              await approveBaseline(b.id, { approval, confirmation: c })
              onChanged()
            }}
          />
        </div>
      )}
      <details>
        <summary className="cursor-pointer text-muted-foreground">Items</summary>
        <BaselineItems id={b.id} />
      </details>
      <form
        className="flex flex-wrap items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          void act.run(async () => setCmp(await compareBaseline(b.id, { window_days: w, investigation_id: investigationId.trim() || undefined })))
        }}
      >
        <Field label="Compare the last (days)">{(id) => <Input id={id} inputMode="numeric" value={windowDays} onChange={(e) => setWindowDays(e.target.value)} className="w-20 font-mono" />}</Field>
        <Field label="Store in investigation (optional)">
          {(id) => <Input id={id} value={investigationId} onChange={(e) => setInvestigationId(e.target.value)} className="w-64 font-mono" placeholder="inv_…" spellCheck={false} />}
        </Field>
        <Button type="submit" variant="outline" size="sm" disabled={act.busy || !Number.isInteger(w) || w < 1 || w > 365}>
          Compare
        </Button>
      </form>
      {act.error && <ErrorNotice error={act.error} />}
      {cmp && <BaselineComparisonView c={cmp} />}
    </section>
  )
}

function CreateBaseline({ onCreated }: { onCreated: (b: Baseline) => void }) {
  const [name, setName] = useState("")
  const [scope, setScope] = useState<ReadonlySet<string>>(new Set(BASELINE_SCOPES))
  const [days, setDays] = useState("7")
  const [notes, setNotes] = useState("")
  const act = useAction()
  const d = Number(days)
  return (
    <form
      className="grid gap-2 rounded-lg border px-3 py-2.5"
      onSubmit={(e) => {
        e.preventDefault()
        void act.run(async () => {
          onCreated(await createBaseline({ name: name.trim(), scope: [...scope], window_days: d, notes: notes.trim() || undefined }))
          setName("")
          setNotes("")
        })
      }}
    >
      <p className="text-[11px] text-muted-foreground">Builds a draft from what Sentinel recorded in the window. Nothing is trusted until you approve it, and even then it is only a comparison reference.</p>
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Name">{(id) => <Input id={id} value={name} maxLength={200} onChange={(e) => setName(e.target.value)} className="w-56" />}</Field>
        <Field label="Window (days)">{(id) => <Input id={id} inputMode="numeric" value={days} onChange={(e) => setDays(e.target.value)} className="w-20 font-mono" />}</Field>
      </div>
      <fieldset className="flex flex-wrap gap-3 text-xs">
        <legend className="mb-1 text-xs font-medium">Scope</legend>
        {BASELINE_SCOPES.map((s) => (
          <label key={s} className="flex items-center gap-1.5">
            <Checkbox
              checked={scope.has(s)}
              onCheckedChange={(v) =>
                setScope((x) => {
                  const n = new Set(x)
                  if (v === true) n.add(s)
                  else n.delete(s)
                  return n
                })
              }
            />
            {s.replace(/_/g, " ")}
          </label>
        ))}
      </fieldset>
      <Field label="Notes (optional)">{(id) => <textarea id={id} className={textareaClass} value={notes} onChange={(e) => setNotes(e.target.value)} />}</Field>
      {act.error && <ErrorNotice error={act.error} />}
      <div>
        <Button type="submit" variant="outline" size="sm" disabled={act.busy || !name.trim() || !scope.size || !Number.isInteger(d) || d < 1 || d > 365}>
          Create draft
        </Button>
      </div>
    </form>
  )
}

function BaselinesSection() {
  const [status, setStatus] = useState("")
  const [offset, setOffset] = useState(0)
  const [selected, setSelected] = useState<string | null>(null)
  const [adding, setAdding] = useState(false)
  const r = useV1Query(`bls:${status}:${offset}`, (signal) => listBaselines({ status: status || undefined, limit: PAGE, offset }, { signal }))
  const shown = r.data?.items.find((b) => b.id === selected) ?? null
  if (r.error?.status === 404) return <Unavailable title="Baselines are not available" reason="The history package is not installed in this Sentinel build." />
  return (
    <div className="grid gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <select
          aria-label="Baseline status"
          className={nativeSelectClass}
          value={status}
          onChange={(e) => {
            setStatus(e.target.value)
            setOffset(0)
          }}
        >
          <option value="">All statuses</option>
          <option value="draft">Draft</option>
          <option value="approved">Approved</option>
          <option value="superseded">Superseded</option>
        </select>
        <Button variant="outline" size="sm" aria-label="Reload baselines" onClick={r.reload}>
          <Icon icon={RefreshIcon} className="size-3" />
        </Button>
        <Button variant="outline" size="sm" aria-expanded={adding} onClick={() => setAdding((v) => !v)}>
          <Icon icon={Add01Icon} className="size-3" />
          New baseline
        </Button>
      </div>
      {adding && (
        <CreateBaseline
          onCreated={(b) => {
            setAdding(false)
            setSelected(b.id)
            setOffset(0)
            r.reload()
          }}
        />
      )}
      {r.error && <ErrorNotice error={r.error} onRetry={r.reload} />}
      {r.loading && !r.data && <Loading />}
      {r.data && (
        <>
          {r.data.items.length ? (
            <Table>
              <TableHeader className={headerClass}>
                <TableRow>
                  <PlainHead>Name</PlainHead>
                  <PlainHead>Status</PlainHead>
                  <PlainHead className="text-right">Items</PlainHead>
                  <PlainHead>Scope</PlainHead>
                  <PlainHead>Created</PlainHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {r.data.items.map((b) => (
                  <TableRow
                    key={b.id}
                    className={rowClass + " text-xs"}
                    data-state={selected === b.id ? "selected" : undefined}
                    tabIndex={0}
                    aria-selected={selected === b.id}
                    onClick={() => setSelected(b.id)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault()
                        setSelected(b.id)
                      }
                    }}
                  >
                    <TableCell>
                      {b.name} <span className="text-muted-foreground">v{b.version}</span>
                    </TableCell>
                    <TableCell>
                      <Tag tone={b.status === "approved" ? "ok" : undefined}>{b.status}</Tag>
                    </TableCell>
                    <TableCell className="tnum text-right">{b.item_count}</TableCell>
                    <TableCell>{b.scope.join(", ")}</TableCell>
                    <TableCell>{fmtTime(b.created_at)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          ) : (
            <Muted>No baselines yet.</Muted>
          )}
          <Pager offset={offset} limit={PAGE} total={r.data.page.total} count={r.data.items.length} onOffset={setOffset} label="baselines" />
        </>
      )}
      {shown && <BaselineDetail key={`${shown.id}:${shown.status}`} b={shown} onChanged={r.reload} />}
    </div>
  )
}

function WatchlistsSection() {
  const { confirm } = useDialogs()
  const [deleted, setDeleted] = useState(false)
  const [offset, setOffset] = useState(0)
  const [name, setName] = useState("")
  const [kind, setKind] = useState<(typeof WATCH_KINDS)[number]>("sha256")
  const [value, setValue] = useState("")
  const [note, setNote] = useState("")
  const [created, setCreated] = useState<string | null>(null)
  const [hitFilter, setHitFilter] = useState("")
  const [hitOffset, setHitOffset] = useState(0)
  const act = useAction()
  const r = useV1Query(`wl:${deleted}:${offset}`, (signal) => listWatchlists({ include_deleted: deleted || undefined, limit: PAGE, offset }, { signal }))
  const hits = useV1Query(`wh:${hitFilter}:${hitOffset}`, (signal) => listWatchHits({ watchlist_id: hitFilter || undefined, limit: PAGE, offset: hitOffset }, { signal }))
  if (r.error?.status === 404) return <Unavailable title="Watchlists are not available" reason="The history package is not installed in this Sentinel build." />
  return (
    <div className="grid gap-2">
      <form
        className="flex flex-wrap items-end gap-2 rounded-lg border px-3 py-2.5"
        onSubmit={(e) => {
          e.preventDefault()
          void act.run(async () => {
            const w = await createWatchlist({ name: name.trim(), kind, value: value.trim(), note: note.trim() || undefined })
            setCreated(`Added “${w.name}”${w.retroactive_hits !== undefined ? `; ${w.retroactive_hits} match(es) in the last 30 days of recordings` : ""}.`)
            setName("")
            setValue("")
            setNote("")
            r.reload()
            hits.reload()
          })
        }}
      >
        <Field label="Name">{(id) => <Input id={id} value={name} onChange={(e) => setName(e.target.value)} className="w-44" />}</Field>
        <Field label="Kind">
          {(id) => (
            <select id={id} className={nativeSelectClass} value={kind} onChange={(e) => setKind(e.target.value as (typeof WATCH_KINDS)[number])}>
              {WATCH_KINDS.map((k) => (
                <option key={k}>{k}</option>
              ))}
            </select>
          )}
        </Field>
        <Field label="Exact value" hint={kind === "host" ? "Exact host; a leading *. matches subdomains." : "Exact value; no wildcards."}>
          {(id) => <Input id={id} value={value} onChange={(e) => setValue(e.target.value)} className="w-64 font-mono" spellCheck={false} />}
        </Field>
        <Field label="Note (optional)">{(id) => <Input id={id} value={note} onChange={(e) => setNote(e.target.value)} className="w-44" />}</Field>
        <Button type="submit" variant="outline" size="sm" disabled={act.busy || !name.trim() || !value.trim()}>
          Add to watchlist
        </Button>
      </form>
      <p className="text-[11px] text-muted-foreground">Matches are recorded locally only: no lookups, no AI, no notifications outside this page.</p>
      {act.error && <ErrorNotice error={act.error} />}
      {created && (
        <p role="status" className="text-xs text-ok">
          {created}
        </p>
      )}
      <ToggleLabel checked={deleted} onChange={setDeleted}>
        Show deleted entries
      </ToggleLabel>
      {r.error && <ErrorNotice error={r.error} onRetry={r.reload} />}
      {r.loading && !r.data && <Loading />}
      {r.data && (
        <>
          {r.data.items.length ? (
            <Table>
              <TableHeader className={headerClass}>
                <TableRow>
                  <PlainHead>Name</PlainHead>
                  <PlainHead>Kind</PlainHead>
                  <PlainHead>Value</PlainHead>
                  <PlainHead className="text-right">Hits</PlainHead>
                  <PlainHead>Last hit</PlainHead>
                  <PlainHead>
                    <span className="sr-only">Actions</span>
                  </PlainHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {r.data.items.map((w) => (
                  <TableRow key={w.id} className="text-xs [&>td]:px-2 [&>td]:py-1">
                    <TableCell>
                      {w.name}
                      {w.note && <div className="text-[10px] text-muted-foreground">{w.note}</div>}
                    </TableCell>
                    <TableCell>{w.kind}</TableCell>
                    <TableCell className="font-mono break-all">{w.value}</TableCell>
                    <TableCell className="tnum text-right">{w.hits}</TableCell>
                    <TableCell>{w.last_hit_at ? fmtTime(w.last_hit_at) : "never"}</TableCell>
                    <TableCell>
                      {w.status === "deleted" ? (
                        <Tag>deleted</Tag>
                      ) : (
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={act.busy}
                          onClick={async () => {
                            if (!(await confirm({ title: `Delete “${w.name}”?`, description: "New matches stop being recorded. Existing hits are kept.", action: "Delete", destructive: true }))) return
                            await act.run(async () => {
                              await deleteWatchlist(w.id)
                              r.reload()
                            })
                          }}
                        >
                          Delete
                        </Button>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          ) : (
            <Muted>No watchlist entries.</Muted>
          )}
          <Pager offset={offset} limit={PAGE} total={r.data.page.total} count={r.data.items.length} onOffset={setOffset} label="watchlist entries" />
        </>
      )}
      <H3>Hits</H3>
      <div className="flex items-center gap-2">
        <select
          aria-label="Filter hits by watchlist entry"
          className={nativeSelectClass}
          value={hitFilter}
          onChange={(e) => {
            setHitFilter(e.target.value)
            setHitOffset(0)
          }}
        >
          <option value="">All entries</option>
          {(r.data?.items ?? []).map((w) => (
            <option key={w.id} value={w.id}>
              {w.name}
            </option>
          ))}
        </select>
        <Button variant="outline" size="sm" aria-label="Reload hits" onClick={hits.reload}>
          <Icon icon={RefreshIcon} className="size-3" />
        </Button>
      </div>
      {hits.error && <ErrorNotice error={hits.error} onRetry={hits.reload} />}
      {hits.data && (
        <>
          {hits.data.items.length ? (
            <ul className="grid gap-0.5 text-xs">
              {hits.data.items.map((h) => (
                <li key={h.id} className="break-all">
                  <span className="tnum font-mono">{fmtTime(h.at)}</span> {h.subject_type} · {h.summary} {h.retroactive && <Tag>retroactive</Tag>}
                </li>
              ))}
            </ul>
          ) : (
            <Muted>No hits.</Muted>
          )}
          <Pager offset={hitOffset} limit={PAGE} total={hits.data.page.total} count={hits.data.items.length} onOffset={setHitOffset} label="hits" />
        </>
      )}
    </div>
  )
}

export default function BaselinesView() {
  return (
    <div className="h-full overflow-auto px-6 pt-5 pb-10">
      <PageTitle title="Baselines & watchlists">
        Compare what this PC looks like now with an approved known-good baseline, and record local matches for values you want to watch. Neither changes rules, exclusions or severity.
      </PageTitle>
      <section aria-labelledby="bl-baselines">
        <SectionTitle>
          <span id="bl-baselines">Baselines</span>
        </SectionTitle>
        <BaselinesSection />
      </section>
      <section aria-labelledby="bl-watch">
        <SectionTitle>
          <span id="bl-watch">Watchlists</span>
        </SectionTitle>
        <WatchlistsSection />
      </section>
    </div>
  )
}
