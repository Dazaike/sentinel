/** Rules/AI replay on saved evidence and report export (docs/api/history.md §3 "Replay", "Export"). */
import { useState } from "react"
import { Download04Icon, RefreshIcon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PlainHead } from "@/components/common"
import { AiReplayPanel } from "@/features/analysis/AiPanel"
import { JobProgress } from "@/features/analysis/JobProgress"
import { DL, ErrorNotice, H3, JsonText, Limitations, Muted, Tag, UntrustedText } from "@/features/shared/kit"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { exportInvestigation, getReplay, replayRules } from "@/lib/v1/api"
import { exportRaw, requestRawExportApproval } from "@/lib/v1/approvals"
import { EXPORT_FORMATS, replayAiComparison, replayRulesComparison, replayRulesResult, type ExportFormat, type ExportResult, type Job, type Replay } from "@/lib/v1/types"
import { arr, parse } from "@/lib/v1/validate"
import { downloadExport } from "./download"
import { ServerApprovalButton } from "./ServerApproval"

const flags = (f: string[][]) => (f.length ? f.map((x) => x.join(": ")).join("; ") : "none")
const yes = (v: boolean | null) => (v === null ? "unknown" : v ? "same" : "different")

/** Parses a replay's mode-specific parts; anything unexpected falls back to escaped JSON. */
function safe<T>(fn: () => T): T | null {
  try {
    return fn()
  } catch {
    return null
  }
}

export function ReplaySummary({ r }: { r: Replay }) {
  const [open, setOpen] = useState(false)
  return (
    <div className="text-xs">
      <button type="button" aria-expanded={open} className="flex w-full flex-wrap items-center gap-2 rounded-md px-1 py-0.5 text-left hover:bg-muted/60" onClick={() => setOpen((v) => !v)}>
        <Tag>{r.mode}</Tag>
        <Tag tone={r.status === "completed" ? "ok" : r.status === "failed" ? "high" : undefined}>{r.status}</Tag>
        <span className="text-muted-foreground">{fmtTime(r.completed_at ?? r.created_at)}</span>
      </button>
      {open && <ReplayView r={r} />}
    </div>
  )
}

export function ReplayView({ r }: { r: Replay }) {
  const rulesCmp = r.mode === "rules" && r.comparison ? safe(() => parse(replayRulesComparison, r.comparison)) : null
  const rulesResults = r.mode === "rules" && r.replayed ? safe(() => parse(arr(replayRulesResult), r.replayed!.results)) : null
  const aiCmp = r.mode === "ai" && r.comparison ? safe(() => parse(replayAiComparison, r.comparison)) : null
  return (
    <div className="grid gap-1.5 rounded-lg border px-3 py-2.5 text-xs">
      <p className="text-muted-foreground">{r.executed_anything ? "The server reports that something was executed." : "Nothing was executed: replay re-evaluates stored records only."}</p>
      {r.mode === "rules" && (
        <>
          {rulesCmp && (
            <p>
              {Object.entries(rulesCmp.counts)
                .map(([k, v]) => `${v} ${k.replace(/_/g, " ")}`)
                .join(" · ")}
              {rulesCmp.all_same ? " · same results as originally recorded" : ""}
            </p>
          )}
          {rulesResults && rulesResults.length > 0 && (
            <Table>
              <TableHeader className={headerClass}>
                <TableRow>
                  <PlainHead>Evidence</PlainHead>
                  <PlainHead>Status</PlainHead>
                  <PlainHead>Originally</PlainHead>
                  <PlainHead>Now</PlainHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rulesResults.map((x) => (
                  <TableRow key={x.evidence_id} className="align-top [&>td]:px-2 [&>td]:py-1">
                    <TableCell className="font-mono">
                      {x.kind}
                      <div className="text-[10px] text-muted-foreground">{x.evidence_id}</div>
                    </TableCell>
                    <TableCell>
                      <Tag tone={x.status === "same" ? "ok" : x.status === "different" ? "med" : undefined}>{x.status.replace(/_/g, " ")}</Tag>
                      {x.notes.map((n, i) => (
                        <div key={i} className="text-[10px] text-muted-foreground">
                          {n}
                        </div>
                      ))}
                    </TableCell>
                    <TableCell>{flags(x.original)}</TableCell>
                    <TableCell>
                      {flags(x.replayed)}
                      {x.added.length > 0 && <div className="text-med">+ {flags(x.added)}</div>}
                      {x.removed.length > 0 && <div className="text-muted-foreground">− {flags(x.removed)}</div>}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </>
      )}
      {r.mode === "ai" && aiCmp && (
        <DL
          rows={[
            ["Verdict", `${aiCmp.from?.verdict ?? "none"} → ${aiCmp.to?.verdict ?? "none"} (${yes(aiCmp.verdict_same)})`],
            ["Confidence", `${aiCmp.from?.confidence ?? "none"} → ${aiCmp.to?.confidence ?? "none"} (${yes(aiCmp.confidence_same)})`],
            ["Model", yes(aiCmp.model_same)],
            ["Evidence", yes(aiCmp.evidence_same)],
            ["Prompt", yes(aiCmp.prompt_same)],
            ["Cached", aiCmp.cached === null ? "unknown" : aiCmp.cached ? "yes" : "no"],
          ]}
        />
      )}
      {((r.mode === "rules" && r.comparison && !rulesCmp) || (r.mode === "ai" && r.comparison && !aiCmp)) && <JsonText value={r.comparison} max={8000} />}
      {r.comparison === null && <Muted>{r.status === "completed" ? "No comparison was produced." : "Not finished yet."}</Muted>}
      <details>
        <summary className="cursor-pointer text-muted-foreground">Versions</summary>
        <JsonText value={r.versions} max={4000} />
      </details>
      <Limitations items={r.limitations} />
    </div>
  )
}

function ReplaySection({ investigationId }: { investigationId: string }) {
  const [job, setJob] = useState<Job | null>(null)
  const [running, setRunning] = useState(false)
  const [replayId, setReplayId] = useState<string | null>(null)
  const [gen, setGen] = useState(0)
  const act = useAction()
  const replay = useV1Query(replayId ? `replay:${replayId}:${gen}` : null, (signal) => getReplay(replayId!, { signal }))
  return (
    <div className="grid gap-2">
      <H3>Rules replay</H3>
      <p className="text-[11px] text-muted-foreground">Re-runs the current deterministic rules on the stored observations and compares with what was recorded. Executes nothing.</p>
      <div>
        <Button
          variant="outline"
          size="sm"
          disabled={act.busy || running}
          onClick={() =>
            act.run(async () => {
              const r = await replayRules(investigationId)
              setReplayId(r.replay.id)
              setRunning(true)
              setJob(r.job)
            })
          }
        >
          Replay rules
        </Button>
      </div>
      {act.error && <ErrorNotice error={act.error} />}
      {job && (
        <JobProgress
          key={job.id}
          job={job}
          title="Rules replay"
          compact
          onDone={() => {
            setRunning(false)
            setGen((g) => g + 1)
          }}
          onError={() => setRunning(false)}
        />
      )}
      <H3>AI replay</H3>
      <p className="text-[11px] text-muted-foreground">Asks a model again on the current evidence and compares with the latest earlier explanation. Same estimate and approval rules as Explain.</p>
      <AiReplayPanel
        investigationId={investigationId}
        onReplay={(id, done) => {
          setJob(null)
          setReplayId(id)
          if (done) setGen((g) => g + 1)
        }}
      />
      {replay.error && <ErrorNotice error={replay.error} onRetry={replay.reload} />}
      {replay.data && (
        <>
          <div className="flex items-center gap-2">
            <H3 className="mt-2">Latest replay</H3>
            <Button variant="ghost" size="icon-xs" aria-label="Reload replay" onClick={replay.reload}>
              <Icon icon={RefreshIcon} className="size-3" />
            </Button>
          </div>
          <ReplayView r={replay.data} />
        </>
      )}
    </div>
  )
}

/** Export metadata and a plain-text preview; HTML is never rendered in the app, only saved. */
export function ExportResultView({ exp, format, onDownload }: { exp: ExportResult; format: ExportFormat; onDownload: () => void }) {
  return (
    <div className="grid gap-1.5 rounded-lg border px-3 py-2.5 text-xs">
      <DL
        rows={[
          ["File", <span key="f" className="font-mono break-all">{exp.filename}</span>],
          ["Size", `${exp.size.toLocaleString("en-US")} bytes`],
          ["SHA-256", <span key="h" className="font-mono break-all">{exp.sha256}</span>],
          ["Redacted", exp.redacted ? "yes (user/computer names, emails, SIDs, private addresses, secrets)" : "no"],
          ["Raw evidence data", exp.include_raw ? "included (unredacted)" : "omitted"],
          ["Created", fmtTime(exp.created_at)],
        ]}
      />
      <div>
        <Button size="sm" onClick={onDownload}>
          <Icon icon={Download04Icon} className="size-3.5" />
          Download
        </Button>
      </div>
      {format === "html" && <p className="text-[11px] text-muted-foreground">HTML reports are not displayed here. Download the file and open it locally; the source is previewed as text below.</p>}
      <UntrustedText label="Report content (plain-text preview, first 4,000 characters)" text={exp.content.slice(0, 4000)} max={4000} />
      <Limitations items={exp.limitations} />
    </div>
  )
}

function ExportSection({ investigationId }: { investigationId: string }) {
  const [format, setFormat] = useState<ExportFormat>("md")
  const [raw, setRaw] = useState(false)
  const [exp, setExp] = useState<{ r: ExportResult; format: ExportFormat } | null>(null)
  const [saved, setSaved] = useState<string | null>(null)
  const act = useAction()
  return (
    <div className="grid gap-2">
      <H3>Export report</H3>
      <fieldset className="flex flex-wrap items-center gap-3 text-xs">
        <legend className="sr-only">Format</legend>
        {EXPORT_FORMATS.map((f) => (
          <label key={f} className="flex items-center gap-1.5">
            <input type="radio" name={`fmt-${investigationId}`} value={f} checked={format === f} onChange={() => setFormat(f)} />
            {f === "md" ? "Markdown" : f.toUpperCase()}
          </label>
        ))}
      </fieldset>
      <label className="flex items-start gap-2 text-xs">
        <Checkbox checked={raw} onCheckedChange={(v) => setRaw(v === true)} className="mt-0.5" />
        <span>Include raw, unredacted evidence data (needs a single-use approval bound to the current evidence)</span>
      </label>
      <div className="flex flex-wrap items-center gap-2">
        {raw ? (
          <ServerApprovalButton
            label="Review raw export…"
            request={() => requestRawExportApproval(investigationId, format)}
            title="Export with raw evidence data?"
            description="The file will contain unredacted evidence data (user names, paths, command lines, addresses). It is saved locally; nothing is uploaded."
            acknowledge="I understand the export contains unredacted data."
            confirmLabel="Approve and export"
            perform={async (_, approval, c) => {
              setExp({ r: await exportRaw(investigationId, format, { approval, confirmation: c }), format })
              setSaved(null)
            }}
          />
        ) : (
          <Button
            variant="outline"
            size="sm"
            disabled={act.busy}
            onClick={() =>
              act.run(async () => {
                setExp({ r: await exportInvestigation(investigationId, format), format })
                setSaved(null)
              })
            }
          >
            Create redacted export
          </Button>
        )}
      </div>
      {act.error && <ErrorNotice error={act.error} />}
      {exp && <ExportResultView exp={exp.r} format={exp.format} onDownload={() => setSaved(downloadExport(exp.r, exp.format))} />}
      {saved && (
        <p role="status" className="text-xs text-ok">
          Saved as {saved}.
        </p>
      )}
    </div>
  )
}

export function ReplayExportTab({ investigationId }: { investigationId: string }) {
  return (
    <div className="grid gap-4">
      <ReplaySection investigationId={investigationId} />
      <ExportSection investigationId={investigationId} />
    </div>
  )
}
