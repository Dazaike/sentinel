/** Identity history of the investigation's subject (docs/api/history.md §3 "History") plus the false-positive review journal entry. */
import { useState, type ReactNode } from "react"
import { Alert02Icon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PlainHead } from "@/components/common"
import { CopyValue, DL, ErrorNotice, Field, H3, Limitations, Loading, Muted, nativeSelectClass, Tag, textareaClass } from "@/features/shared/kit"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { createFpReview, getHistory } from "@/lib/v1/api"
import { FP_DECISIONS, type FpDecision, type FpReview, type History } from "@/lib/v1/types"
import { FP_DECISION_LABEL } from "./logic"
import { ReplaySummary } from "./replay"

function Section({ title, count, children }: { title: string; count?: number; children: ReactNode }) {
  return (
    <section>
      <H3>
        {title}
        {count !== undefined && <span className="font-normal text-muted-foreground">({count})</span>}
      </H3>
      {children}
    </section>
  )
}

const dataText = (d: Record<string, unknown>) =>
  Object.entries(d)
    .map(([k, v]) => `${k}: ${typeof v === "string" ? v : JSON.stringify(v)}`)
    .join(" · ")

export function FpReviewList({ reviews }: { reviews: FpReview[] }) {
  if (!reviews.length) return <Muted>No reviews recorded.</Muted>
  return (
    <ul className="grid gap-1 text-xs">
      {reviews.map((r) => (
        <li key={r.id} className="rounded-md border px-2.5 py-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <Tag>{FP_DECISION_LABEL[r.decision]}</Tag>
            {r.rule_id && <span className="font-mono">{r.rule_id}</span>}
            <span className="text-muted-foreground">
              {fmtTime(r.created_at)} · {r.actor}
            </span>
            {r.supersedes && <span className="text-muted-foreground">corrects {r.supersedes}</span>}
          </div>
          {r.note && <div className="mt-0.5 break-words">{r.note}</div>}
          {r.evidence_refs.length > 0 && <div className="font-mono text-[11px] text-muted-foreground">{r.evidence_refs.join(", ")}</div>}
        </li>
      ))}
    </ul>
  )
}

function FpReviewForm({ investigationId, reviews, ruleIds, evidenceIds, onSaved }: { investigationId: string; reviews: FpReview[]; ruleIds: string[]; evidenceIds: ReadonlySet<string>; onSaved: () => void }) {
  const [decision, setDecision] = useState<FpDecision>("needs_more_info")
  const [ruleId, setRuleId] = useState("")
  const [note, setNote] = useState("")
  const [refs, setRefs] = useState("")
  const [supersedes, setSupersedes] = useState("")
  const act = useAction()
  const refList = refs
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean)
  const unknown = refList.filter((x) => !evidenceIds.has(x))
  return (
    <form
      className="grid gap-2 rounded-lg border px-3 py-2.5"
      onSubmit={(e) => {
        e.preventDefault()
        void act.run(async () => {
          await createFpReview({
            investigation_id: investigationId,
            decision,
            rule_id: ruleId.trim() || undefined,
            note: note.trim() || undefined,
            evidence_refs: refList.length ? refList : undefined,
            supersedes: supersedes || undefined,
          })
          setNote("")
          setRefs("")
          setSupersedes("")
          onSaved()
        })
      }}
    >
      <p className="text-[11px] text-muted-foreground">A review is a journal entry only: it never changes rules, exclusions or severity. To silence a rule, use the Rules tab.</p>
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Decision">
          {(id) => (
            <select id={id} className={nativeSelectClass} value={decision} onChange={(e) => setDecision(e.target.value as FpDecision)}>
              {FP_DECISIONS.map((d) => (
                <option key={d} value={d}>
                  {FP_DECISION_LABEL[d]}
                </option>
              ))}
            </select>
          )}
        </Field>
        <Field label="Rule (optional)">
          {(id) => (
            <>
              <Input id={id} list={`${id}-rules`} value={ruleId} onChange={(e) => setRuleId(e.target.value)} className="w-48 font-mono" spellCheck={false} />
              <datalist id={`${id}-rules`}>
                {ruleIds.map((r) => (
                  <option key={r} value={r} />
                ))}
              </datalist>
            </>
          )}
        </Field>
        {reviews.length > 0 && (
          <Field label="Corrects review (optional)">
            {(id) => (
              <select id={id} className={nativeSelectClass} value={supersedes} onChange={(e) => setSupersedes(e.target.value)}>
                <option value="">none</option>
                {reviews.map((r) => (
                  <option key={r.id} value={r.id}>
                    {FP_DECISION_LABEL[r.decision]} · {fmtTime(r.created_at)}
                  </option>
                ))}
              </select>
            )}
          </Field>
        )}
      </div>
      <Field label="Note">{(id) => <textarea id={id} className={textareaClass} value={note} maxLength={4000} onChange={(e) => setNote(e.target.value)} />}</Field>
      <Field label="Evidence ids (optional)" hint="Space- or comma-separated ev_… ids of this investigation.">
        {(id) => <Input id={id} value={refs} onChange={(e) => setRefs(e.target.value)} className="font-mono" spellCheck={false} />}
      </Field>
      {unknown.length > 0 && <p className="text-xs text-med">Not evidence of this investigation: {unknown.join(", ")}</p>}
      {act.error && <ErrorNotice error={act.error} />}
      <div>
        <Button type="submit" variant="outline" size="sm" disabled={act.busy || unknown.length > 0}>
          Record review
        </Button>
      </div>
    </form>
  )
}

export function HistoryView({ h }: { h: History }) {
  const id = h.identity
  return (
    <div className="grid gap-1">
      <DL
        rows={[
          ["Subject", id ? `${id.type}${id.quality ? ` (${id.quality.replace(/_/g, " ")})` : ""}` : "unknown"],
          ["Identity key", id?.key ? <CopyValue key="k" value={id.key} /> : "none"],
          ["Name", id?.name ?? "unknown"],
          ["Path", id?.path ? <CopyValue key="p" value={id.path} /> : "unknown"],
          ["SHA-256", id?.sha256.length ? <span key="h" className="grid">{id.sha256.map((s) => <CopyValue key={s} value={s} />)}</span> : "not measured"],
          ["First seen", h.first_seen ? fmtTime(h.first_seen) : "never recorded"],
          ["Last seen", h.last_seen ? fmtTime(h.last_seen) : "never recorded"],
          ["Ended", h.ended_at ? fmtTime(h.ended_at) : "not recorded"],
        ]}
      />
      {!h.recorded && <Muted>No live or scan observation of this identity was recorded.</Muted>}
      {h.file && (
        <p className="text-xs text-muted-foreground">
          File {h.file.path ?? "unknown"}: first seen {fmtTime(h.file.first_seen)}, last seen {fmtTime(h.file.last_seen)}, {h.file.identities} runtime identit{h.file.identities === 1 ? "y" : "ies"}
        </p>
      )}
      {h.pid_reuse.length > 0 && (
        <Section title="PID reuse" count={h.pid_reuse.length}>
          <ul className="grid gap-1 text-xs">
            {h.pid_reuse.map((p) => (
              <li key={p.key} className="flex items-start gap-1.5 text-high">
                <Icon icon={Alert02Icon} className="mt-0.5 size-3" />
                <span>
                  {p.name ?? "unknown"} created {fmtTime(p.created_utc)}, seen {fmtTime(p.first_seen)} – {fmtTime(p.last_seen)}. {p.note}
                </span>
              </li>
            ))}
          </ul>
        </Section>
      )}
      <Section title="Versions" count={h.versions.length}>
        {h.versions.length ? (
          <Table>
            <TableHeader className={headerClass}>
              <TableRow>
                <PlainHead>File or event</PlainHead>
                <PlainHead>SHA-256</PlainHead>
                <PlainHead>Signer</PlainHead>
                <PlainHead>Seen</PlainHead>
                <PlainHead>Source</PlainHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {h.versions.map((v, i) => (
                <TableRow key={i} className="text-xs [&>td]:px-2 [&>td]:py-1">
                  <TableCell className="break-all">{v.path ?? v.summary ?? v.kind ?? ""}</TableCell>
                  <TableCell className="font-mono">{v.sha256 ? `${v.sha256.slice(0, 16)}…` : "unknown"}</TableCell>
                  <TableCell>{v.signer ?? ""}</TableCell>
                  <TableCell className="whitespace-nowrap">{v.at ? fmtTime(v.at) : `${fmtTime(v.first_seen)} – ${fmtTime(v.last_seen)}`}</TableCell>
                  <TableCell className="text-muted-foreground">{v.source ?? ""}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        ) : (
          <Muted>No versions recorded.</Muted>
        )}
      </Section>
      <Section title="Hash changes" count={h.hash_changes.length}>
        {h.hash_changes.length ? (
          <ul className="grid gap-1 text-xs">
            {h.hash_changes.map((c) => (
              <li key={c.id}>
                <span className="tnum font-mono">{fmtTime(c.at)}</span> {c.summary}
                <div className="font-mono text-[11px] break-all text-muted-foreground">{dataText(c.data)}</div>
              </li>
            ))}
          </ul>
        ) : (
          <Muted>No hash change recorded (hashes are known only when a scan or registration measured them).</Muted>
        )}
      </Section>
      <Section title="Rule events" count={h.rule_events.length}>
        {h.rule_events.length ? (
          <ul className="grid gap-0.5 text-xs">
            {h.rule_events.map((e) => (
              <li key={e.id}>
                <span className="tnum font-mono">{fmtTime(e.at)}</span> {e.type.replace(/_/g, " ")} <span className="font-mono">{e.rule_id ?? ""}</span>
                {e.basis && <span className="text-muted-foreground"> · linked by {e.basis.replace(/_/g, " ")}</span>}
              </li>
            ))}
          </ul>
        ) : (
          <Muted>No rule events linked.</Muted>
        )}
      </Section>
      <Section title="Replays" count={h.replays.length}>
        {h.replays.length ? (
          <ul className="grid gap-1">
            {h.replays.map((r) => (
              <li key={r.id}>
                <ReplaySummary r={r} />
              </li>
            ))}
          </ul>
        ) : (
          <Muted>No replays yet (Replay & export tab).</Muted>
        )}
      </Section>
      <Section title="Watchlist hits" count={h.watch_hits.length}>
        {h.watch_hits.length ? (
          <ul className="grid gap-0.5 text-xs">
            {h.watch_hits.map((w) => (
              <li key={w.id}>
                <span className="tnum font-mono">{fmtTime(w.at)}</span> {w.summary} {w.retroactive && <Tag>retroactive</Tag>}
              </li>
            ))}
          </ul>
        ) : (
          <Muted>No watchlist hits.</Muted>
        )}
      </Section>
      <Limitations items={h.limitations} />
    </div>
  )
}

export function HistoryTab({ investigationId, evidenceIds }: { investigationId: string; evidenceIds: ReadonlySet<string> }) {
  const r = useV1Query(`hist:${investigationId}`, (signal) => getHistory(investigationId, { signal }))
  return (
    <div className="grid gap-2">
      {r.error && <ErrorNotice error={r.error} onRetry={r.reload} />}
      {r.loading && !r.data && <Loading label="Loading history…" />}
      {r.data && (
        <>
          <HistoryView h={r.data} />
          <Section title="False-positive reviews" count={r.data.fp_reviews.length}>
            <FpReviewList reviews={r.data.fp_reviews} />
            <FpReviewForm
              investigationId={investigationId}
              reviews={r.data.fp_reviews}
              ruleIds={[...new Set([...r.data.rule_events, ...r.data.fp_reviews].map((x) => x.rule_id).filter((x): x is string => !!x))]}
              evidenceIds={evidenceIds}
              onSaved={r.reload}
            />
          </Section>
        </>
      )}
    </div>
  )
}
