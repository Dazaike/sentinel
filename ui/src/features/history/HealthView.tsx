/** Detector health and coverage, history storage and approval-gated cleanup (docs/api/history.md §3). */
import { useState } from "react"
import { RefreshIcon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PageTitle, PlainHead, SectionTitle } from "@/components/common"
import { DL, ErrorNotice, Field, JsonText, Limitations, Loading, Muted, Tag, Unavailable } from "@/features/shared/kit"
import { useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { getDetectorHealth, getStorage } from "@/lib/v1/api"
import { storageCleanup, requestCleanupApproval } from "@/lib/v1/approvals"
import type { CleanupResult, Detector, Storage } from "@/lib/v1/types"
import { bytes } from "./logic"
import { ServerApprovalButton } from "./ServerApproval"

const STATUS_TONE: Record<string, "ok" | "med" | "high" | undefined> = { ok: "ok", degraded: "med", partial: "med", stale: "high", error: "high", never: undefined, unknown: undefined }

function DetectorRow({ d }: { d: Detector }) {
  const coverage = d.coverage_ratio === null || d.coverage_ratio === undefined ? null : `${(d.coverage_ratio * 100).toFixed(0)}% of the last ${d.window_hours ?? 24} h`
  const last = d.last_observed_at ?? d.last_finished_at ?? null
  return (
    <TableRow className="align-top text-xs [&>td]:px-2 [&>td]:py-1">
      <TableCell>
        {d.name || d.id}
        <div className="font-mono text-[10px] text-muted-foreground">{d.id}</div>
      </TableCell>
      <TableCell>
        <Tag tone={STATUS_TONE[d.status]}>{d.status}</Tag>
      </TableCell>
      <TableCell>
        {coverage ?? (d.processes !== undefined && d.processes !== null ? `${d.processes} processes, ${d.without_signature ?? 0} without signature data` : d.items !== undefined && d.items !== null ? `${d.items} items${d.items_truncated ? " (truncated)" : ""}` : "")}
        {d.gaps && d.gaps.length > 0 && <div className="text-med">{d.gaps.length} gap(s)</div>}
        {d.ran_elevated === false && <div className="text-med">last run without administrator rights</div>}
      </TableCell>
      <TableCell className="whitespace-nowrap">{last ? fmtTime(last) : "never"}</TableCell>
      <TableCell className="break-words text-muted-foreground">
        {d.reason}
        {(d.recorder || d.recent || (d.gaps && d.gaps.length > 0)) && (
          <details>
            <summary className="cursor-pointer">Details</summary>
            {d.gaps && d.gaps.length > 0 && (
              <ul className="font-mono text-[10px]">
                {d.gaps.map((g, i) => (
                  <li key={i}>
                    {fmtTime(g.from)} – {fmtTime(g.to)} {g.seconds !== null && `(${g.seconds} s)`}
                  </li>
                ))}
              </ul>
            )}
            {d.recent && (
              <ul className="text-[10px]">
                {d.recent.map((x, i) => (
                  <li key={i}>
                    {fmtTime(x.finished_at)} {x.status} ·{" "}
                    {Object.entries(x.flag_counts)
                      .map(([k, v]) => `${k} ${v}`)
                      .join(" ")}
                  </li>
                ))}
              </ul>
            )}
            {d.recorder && <JsonText value={d.recorder} max={4000} />}
          </details>
        )}
      </TableCell>
    </TableRow>
  )
}

function HealthSection() {
  const r = useV1Query("det-health", (signal) => getDetectorHealth({ signal }))
  if (r.error?.status === 404) return <Unavailable title="Detector health is not available" reason="The history package is not installed in this Sentinel build." />
  return (
    <div className="grid gap-2">
      <div>
        <Button variant="outline" size="sm" aria-label="Reload detector health" onClick={r.reload}>
          <Icon icon={RefreshIcon} className="size-3" />
        </Button>
      </div>
      {r.error && <ErrorNotice error={r.error} onRetry={r.reload} />}
      {r.loading && !r.data && <Loading />}
      {r.data && (
        <>
          <p className="text-xs">
            Live recording hook: {r.data.hooks.live ? "active" : <span className="text-high">not active</span>} · Scan recording hook:{" "}
            {r.data.hooks.module ? "active" : <span className="text-high">not active</span>}
          </p>
          <Table>
            <TableHeader className={headerClass}>
              <TableRow>
                <PlainHead>Detector</PlainHead>
                <PlainHead>Status</PlainHead>
                <PlainHead>Coverage</PlainHead>
                <PlainHead>Last data</PlainHead>
                <PlainHead>Reason</PlainHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {r.data.detectors.map((d) => (
                <DetectorRow key={d.id} d={d} />
              ))}
            </TableBody>
          </Table>
          <Limitations items={r.data.limitations} />
        </>
      )}
    </div>
  )
}

const rowsText = (m: Record<string, number>) =>
  Object.entries(m)
    .filter(([, v]) => v > 0)
    .map(([k, v]) => `${k} ${v}`)
    .join(" · ") || "nothing"

export function StoragePanel({ s, onCleaned }: { s: Storage; onCleaned: (r: CleanupResult) => void }) {
  const [before, setBefore] = useState("")
  const valid = !before || /^\d{4}-\d{2}-\d{2}$/.test(before)
  return (
    <div className="grid gap-2 text-xs">
      <DL
        labelWidth="w-36"
        rows={[
          ["Database", `${bytes(s.database.size_bytes)} (+ ${bytes(s.database.wal_bytes)} log, ${bytes(s.database.free_pages_bytes)} reusable)`],
          ["Disk", `${bytes(s.disk.free_bytes)} free of ${bytes(s.disk.total_bytes)}`],
          ["Retention", `${s.retention.days} days (${s.retention.setting}); cutoff ${fmtTime(s.retention.cutoff)}`],
          ["Eligible now", rowsText(s.retention.eligible)],
        ]}
      />
      {s.database.note && <Muted>{s.database.note}</Muted>}
      <Table>
        <TableHeader className={headerClass}>
          <TableRow>
            <PlainHead>Table</PlainHead>
            <PlainHead className="text-right">Rows</PlainHead>
            <PlainHead>Oldest</PlainHead>
            <PlainHead>Newest</PlainHead>
            <PlainHead>Cleanup</PlainHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {s.tables.map((t) => (
            <TableRow key={t.name} className="text-xs [&>td]:px-2 [&>td]:py-1">
              <TableCell className="font-mono">{t.name}</TableCell>
              <TableCell className="tnum text-right">{t.rows.toLocaleString("en-US")}</TableCell>
              <TableCell>{t.oldest ? fmtTime(t.oldest) : ""}</TableCell>
              <TableCell>{t.newest ? fmtTime(t.newest) : ""}</TableCell>
              <TableCell>{t.cleanup}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      <div className="flex flex-wrap items-end gap-2">
        <Field label="Delete history recorded before (optional)" hint="Empty: the retention cutoff. Baselines, reviews and exports are never deleted.">
          {(id) => <Input id={id} type="date" value={before} onChange={(e) => setBefore(e.target.value)} className="w-44 font-mono" />}
        </Field>
        <ServerApprovalButton
          label="Clean up…"
          destructive
          disabled={!valid}
          request={async () => (before ? requestCleanupApproval(before) : s.cleanup.approval_request)}
          title="Delete recorded history?"
          description="Deletes recorded observations older than the cutoff. The approval is bound to the exact row counts; if they change before you confirm, ask again."
          acknowledge="I understand these rows are deleted permanently."
          confirmLabel="Approve and delete"
          preview={(req) => (
            <p className="text-xs">
              Cutoff {typeof req.params.before === "string" ? req.params.before : "retention default"}.
              {!before && ` Currently eligible: ${rowsText(s.retention.eligible)}.`}
            </p>
          )}
          perform={async (req, approval, c) => onCleaned(await storageCleanup({ request: req, approval, confirmation: c }))}
        />
      </div>
      <Limitations items={s.limitations} />
    </div>
  )
}

function StorageSection() {
  const r = useV1Query("storage", (signal) => getStorage({ signal }))
  const [done, setDone] = useState<CleanupResult | null>(null)
  if (r.error?.status === 404) return <Unavailable title="Storage is not available" reason="The history package is not installed in this Sentinel build." />
  return (
    <div className="grid gap-2">
      {r.error && <ErrorNotice error={r.error} onRetry={r.reload} />}
      {r.loading && !r.data && <Loading />}
      {r.data && (
        <StoragePanel
          s={r.data}
          onCleaned={(x) => {
            setDone(x)
            r.reload()
          }}
        />
      )}
      {done && (
        <p role="status" className="text-xs text-ok">
          Deleted {done.total} rows recorded before {done.cutoff}: {rowsText(done.deleted)}.
        </p>
      )}
    </div>
  )
}

export default function HealthView() {
  return (
    <div className="h-full overflow-auto px-6 pt-5 pb-10">
      <PageTitle title="Health & storage">How completely Sentinel has been recording, and how much history it keeps. Cleanup needs your approval.</PageTitle>
      <section aria-labelledby="hs-health">
        <SectionTitle>
          <span id="hs-health">Detector health</span>
        </SectionTitle>
        <HealthSection />
      </section>
      <section aria-labelledby="hs-storage">
        <SectionTitle>
          <span id="hs-storage">Storage</span>
        </SectionTitle>
        <StorageSection />
      </section>
    </div>
  )
}
