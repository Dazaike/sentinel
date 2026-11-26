/** Investigation timeline (docs/api/history.md §3 "TimelineItem list"): correlation, never causation. */
import { useState } from "react"
import { Alert02Icon } from "@hugeicons/core-free-icons"
import { Icon } from "@/components/common"
import { ErrorNotice, Field, Limitations, Loading, Muted, nativeSelectClass, Pager, Tag } from "@/features/shared/kit"
import { useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { getTimeline } from "@/lib/v1/api"
import { TRUST_LABEL } from "@/lib/v1/present"
import type { Timeline, TimelineItem, TrustClass } from "@/lib/v1/types"
import { cn } from "@/lib/utils"
import { isPidReuse, relationText } from "./logic"

export const CORRELATION_NOTE = "Correlation, not causation: items are linked by shared identity, attributes or a time window. Nothing here shows that one event caused another."

const AT_QUALITY_TEXT: Record<string, string> = {
  observed: "observed (the source reports when it happened)",
  collected: "collected (when Sentinel captured it)",
  estimated: "estimated (derived, not recorded)",
  missing: "no time recorded",
}

const PAGE = 50
const WINDOWS = [0, 30, 120, 600, 3600] as const

function Item({ i, onEvidence }: { i: TimelineItem; onEvidence?: (id: string) => void }) {
  const reuse = isPidReuse(i)
  const tc = i.trust_class as TrustClass | null
  const claim = tc === "model_interpretation" || tc === "external_claim"
  return (
    <li className={cn("grid gap-0.5 border-l-2 py-1.5 pl-3 text-xs", reuse ? "border-high/60 bg-high/5" : claim ? "border-info/50" : "border-border")}>
      <div className="flex flex-wrap items-center gap-2">
        <time dateTime={i.at ?? undefined} className="tnum font-mono">
          {i.at ? fmtTime(i.at) : "no time"}
        </time>
        <span title={AT_QUALITY_TEXT[i.at_quality]}>
          <Tag>{i.at_quality}</Tag>
        </span>
        <span className="font-mono text-muted-foreground">{i.kind}</span>
        {claim && tc && <Tag tone="info">{TRUST_LABEL[tc]}</Tag>}
        {i.superseded_by && <Tag>superseded</Tag>}
      </div>
      <div className="break-words">{i.summary}</div>
      <div className="flex flex-wrap items-center gap-x-3 text-[11px] text-muted-foreground">
        <span className={reuse ? "flex items-center gap-1 text-high" : undefined}>
          {reuse && <Icon icon={Alert02Icon} className="size-3" />}
          {relationText(i)}
        </span>
        {i.source && <span>{i.source}</span>}
        {i.duplicates.length > 0 && <span>{i.duplicates.length} identical record(s) merged</span>}
        {i.evidence_ref && onEvidence && (
          <button type="button" className="text-info hover:underline" onClick={() => onEvidence(i.evidence_ref!)}>
            evidence {i.evidence_ref}
          </button>
        )}
      </div>
      {i.correlation.note && <div className="text-[11px] text-muted-foreground">{i.correlation.note}</div>}
    </li>
  )
}

export function TimelineView({ t, onEvidence }: { t: Timeline; onEvidence?: (id: string) => void }) {
  const reuse = t.items.filter(isPidReuse).length
  return (
    <div className="grid gap-2">
      <p className="rounded-md border border-info/40 bg-info/6 px-2.5 py-1.5 text-xs text-info">{CORRELATION_NOTE}</p>
      {t.identity && (
        <p className="text-[11px] text-muted-foreground">
          Subject: {t.identity.type} <span className="font-mono">{t.identity.key ?? "no runtime identity"}</span>
          {t.identity.quality && ` (${t.identity.quality.replace(/_/g, " ")})`}
        </p>
      )}
      {reuse > 0 && (
        <p role="note" className="text-xs text-high">
          {reuse} item(s) on this page belong to a different process that reused the PID. They are shown for context and never merged.
        </p>
      )}
      {t.gaps.length > 0 && (
        <details open>
          <summary className="cursor-pointer text-xs font-medium text-med">Recording gaps ({t.gaps.length})</summary>
          <ul className="mt-1 grid gap-0.5 text-xs">
            {t.gaps.map((g, i) => (
              <li key={i}>
                <span className="tnum font-mono">
                  {fmtTime(g.from)} – {fmtTime(g.to)}
                </span>{" "}
                <span className="text-muted-foreground">{g.reason}</span>
              </li>
            ))}
          </ul>
        </details>
      )}
      {t.items.length ? (
        <ol aria-label="Timeline" className="grid gap-1">
          {t.items.map((i) => (
            <Item key={i.id} i={i} onEvidence={onEvidence} />
          ))}
        </ol>
      ) : (
        <Muted>Nothing recorded for this investigation yet.</Muted>
      )}
      <Limitations items={t.limitations} />
    </div>
  )
}

export function TimelineTab({ investigationId, onEvidence }: { investigationId: string; onEvidence: (id: string) => void }) {
  const [windowS, setWindowS] = useState(120)
  const [offset, setOffset] = useState(0)
  const r = useV1Query(`tl:${investigationId}:${windowS}:${offset}`, (signal) => getTimeline(investigationId, { offset, limit: PAGE, window_s: windowS }, { signal }))
  return (
    <div className="grid gap-2">
      <Field label="Time window for correlation" hint="Items recorded this close to the subject are listed as correlated by time.">
        {(id) => (
          <select
            id={id}
            className={cn(nativeSelectClass, "w-40")}
            value={windowS}
            onChange={(e) => {
              setWindowS(Number(e.target.value))
              setOffset(0)
            }}
          >
            {WINDOWS.map((w) => (
              <option key={w} value={w}>
                {w === 0 ? "off (identity only)" : w < 60 ? `${w} s` : `${w / 60} min`}
              </option>
            ))}
          </select>
        )}
      </Field>
      {r.error && <ErrorNotice error={r.error} onRetry={r.reload} />}
      {r.loading && !r.data && <Loading label="Loading timeline…" />}
      {r.data && (
        <>
          <TimelineView t={r.data} onEvidence={onEvidence} />
          <Pager offset={offset} limit={PAGE} total={r.data.page.total} count={r.data.items.length} onOffset={setOffset} label="timeline items" />
        </>
      )}
    </div>
  )
}
