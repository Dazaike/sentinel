/** Bounded process/evidence graph as an accessible adjacency list (docs/api/history.md §3 "Graph"). */
import { useState } from "react"
import { ErrorNotice, Field, Limitations, Loading, Muted, nativeSelectClass, Tag } from "@/features/shared/kit"
import { useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { getGraph } from "@/lib/v1/api"
import type { Graph, GraphEdge, GraphNode } from "@/lib/v1/types"

const DEPTHS = [1, 2, 3, 4] as const
const LIMITS = [25, 100, 250, 500] as const
const PROP_KEYS = ["path", "pid", "created_utc", "state", "public", "status", "first_seen", "last_seen", "ended_at"] as const

const propText = (n: GraphNode) =>
  PROP_KEYS.filter((k) => n.props[k] !== undefined && n.props[k] !== null)
    .map((k) => `${k.replace(/_/g, " ")}: ${typeof n.props[k] === "string" ? (n.props[k] as string) : JSON.stringify(n.props[k])}`)
    .join(" · ")

function EdgeLine({ e, target, dir }: { e: GraphEdge; target: GraphNode | undefined; dir: "out" | "in" }) {
  return (
    <li className="grid gap-0.5">
      <span>
        <span className="text-muted-foreground">{dir === "out" ? "→" : "←"}</span> <span className="font-mono">{e.type.replace(/_/g, " ")}</span>{" "}
        <span className="break-all">{target?.label ?? (dir === "out" ? e.to : e.from)}</span>{" "}
        <Tag tone={e.certainty === "observed" ? "ok" : "med"}>{e.certainty}</Tag>
      </span>
      <span className="pl-4 text-[11px] text-muted-foreground">
        source {e.provenance.source || "unknown"}
        {e.provenance.detail && ` (${e.provenance.detail})`}
        {e.observed_at && ` · ${fmtTime(e.observed_at)}`}
      </span>
    </li>
  )
}

export function GraphView({ g }: { g: Graph }) {
  const byId = new Map(g.nodes.map((n) => [n.id, n]))
  const out = new Map<string, GraphEdge[]>()
  const inc = new Map<string, GraphEdge[]>()
  for (const e of g.edges) {
    out.set(e.from, [...(out.get(e.from) ?? []), e])
    inc.set(e.to, [...(inc.get(e.to) ?? []), e])
  }
  const nodes = [...g.nodes].sort((a, b) => (a.id === g.root ? -1 : b.id === g.root ? 1 : 0))
  return (
    <div className="grid gap-2 text-xs">
      {g.truncated && (
        <p role="note" className="text-med">
          The graph was cut at the node limit, the edge cap or the per-node fan-out; some relations are not shown. Raise the limit to see more.
        </p>
      )}
      <p className="text-[11px] text-muted-foreground">
        {g.nodes.length} nodes · {g.edges.length} edges · depth {g.depth}. “inferred” relations are derived, not recorded facts.
      </p>
      <ul aria-label="Graph nodes and their relations" className="grid gap-1.5">
        {nodes.map((n) => (
          <li key={n.id} className="rounded-md border px-2.5 py-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <Tag>{n.type}</Tag>
              <span className="font-medium break-all">{n.label}</span>
              {n.id === g.root && <Tag tone="info">subject</Tag>}
            </div>
            {propText(n) && <div className="mt-0.5 text-[11px] break-all text-muted-foreground">{propText(n)}</div>}
            {(out.has(n.id) || inc.has(n.id)) && (
              <ul aria-label={`Relations of ${n.label}`} className="mt-1 grid gap-1">
                {(out.get(n.id) ?? []).map((e) => (
                  <EdgeLine key={e.id} e={e} target={byId.get(e.to)} dir="out" />
                ))}
                {(inc.get(n.id) ?? []).map((e) => (
                  <EdgeLine key={`in:${e.id}`} e={e} target={byId.get(e.from)} dir="in" />
                ))}
              </ul>
            )}
          </li>
        ))}
      </ul>
      {!g.nodes.length && <Muted>No recorded relations.</Muted>}
      <Limitations items={g.limitations} />
    </div>
  )
}

export function GraphTab({ investigationId }: { investigationId: string }) {
  const [depth, setDepth] = useState(2)
  const [limit, setLimit] = useState(100)
  const r = useV1Query(`graph:${investigationId}:${depth}:${limit}`, (signal) => getGraph(investigationId, { depth, limit }, { signal }))
  return (
    <div className="grid gap-2">
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Depth">
          {(id) => (
            <select id={id} className={nativeSelectClass} value={depth} onChange={(e) => setDepth(Number(e.target.value))}>
              {DEPTHS.map((d) => (
                <option key={d}>{d}</option>
              ))}
            </select>
          )}
        </Field>
        <Field label="Node limit">
          {(id) => (
            <select id={id} className={nativeSelectClass} value={limit} onChange={(e) => setLimit(Number(e.target.value))}>
              {LIMITS.map((d) => (
                <option key={d}>{d}</option>
              ))}
            </select>
          )}
        </Field>
      </div>
      {r.error && <ErrorNotice error={r.error} onRetry={r.reload} />}
      {r.loading && !r.data && <Loading label="Loading graph…" />}
      {r.data && <GraphView g={r.data} />}
    </div>
  )
}
