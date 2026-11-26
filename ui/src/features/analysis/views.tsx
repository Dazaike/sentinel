import { Fragment, useEffect, useState } from "react"
import { CopyButton, CopyValue, DL, ErrorNotice, H3, Loading, Muted, Tag } from "@/features/shared/kit"
import { fmtTime } from "@/lib/format"
import { getAnalysis } from "@/lib/v1/api"
import { toV1Error, type V1Error } from "@/lib/v1/errors"
import { formatCost, formatTokens, previewSummary, segmentRedactions, VERDICT_LABEL } from "@/lib/v1/present"
import { analysisResult, chatAnswer, type Analysis, type ChatMessage, type CompareSummary, type Proposal, type TransferPreview, type Verdict, type VerdictValue } from "@/lib/v1/types"
import { InvalidResponseError, parse } from "@/lib/v1/validate"

/** Exact redacted payload the server would send, rendered as plain text with placeholders marked. */
export function TransferPreviewView({ preview }: { preview: TransferPreview }) {
  const s = previewSummary(preview)
  return (
    <div className="grid gap-2">
      <DL
        rows={[
          ["Payload digest", <CopyValue key="d" value={s.digest} />],
          ["Size", `${s.bytes.toLocaleString("en-US")} bytes · ${s.lines} lines · ${s.placeholders} redaction marks`],
          ["Redacted", preview.redacted ? "yes" : "no (local provider: data stays on this PC)"],
          ["Fields sent", s.sent.length ? s.sent.join(", ") + (preview.fields_sent_truncated ? " … (list truncated)" : "") : "none"],
          ["Fields redacted", s.redacted.length ? s.redacted.join(", ") : "none"],
          ...(preview.prompt_version ? [["Prompt version", preview.prompt_version] as [string, React.ReactNode]] : []),
        ]}
      />
      <div className="flex items-center gap-2 text-xs font-medium">
        Exact text that leaves this PC
        <CopyButton value={preview.preview_text} label="Copy preview text" />
      </div>
      <pre aria-label="Redacted transfer preview" className="max-h-72 overflow-auto rounded-md border bg-panel px-2.5 py-2 font-mono text-[11px] leading-normal whitespace-pre-wrap break-all">
        {segmentRedactions(preview.preview_text).map((seg, i) =>
          seg.redacted ? (
            <mark key={i} className="rounded-sm bg-med/15 px-0.5 text-med">
              {seg.text}
            </mark>
          ) : (
            <Fragment key={i}>{seg.text}</Fragment>
          ),
        )}
      </pre>
      {preview.preview_truncated && <p className="text-[11px] text-med">The preview text is truncated for display; the digest covers the full payload.</p>}
      {preview.note && <p className="text-[11px] text-muted-foreground">{preview.note}</p>}
    </div>
  )
}

const STANCE_LABEL = { supports: "supports", contradicts: "contradicts", context: "context" } as const
const REC_LABEL = { investigate: "Investigate", monitor: "Monitor", remove_manually: "Remove manually", no_action: "No action", collect_more: "Collect more data" } as const

function Refs({ refs, onEvidence }: { refs: string[]; onEvidence?: (id: string) => void }) {
  if (!refs.length) return <span className="text-[11px] text-high">no evidence cited</span>
  return (
    <span className="flex flex-wrap gap-1">
      {refs.map((r) =>
        onEvidence ? (
          <button key={r} type="button" onClick={() => onEvidence(r)} className="rounded-sm font-mono text-[10px] text-info hover:underline">
            {r}
          </button>
        ) : (
          <span key={r} className="font-mono text-[10px] text-muted-foreground">
            {r}
          </span>
        ),
      )}
    </span>
  )
}

export function ProposalSummary({ p }: { p: Proposal }) {
  return (
    <DL
      rows={[
        ["Type", p.type === "rule_exception" ? "Rule exception" : "Severity adjustment"],
        ["Rule", <CopyValue key="r" value={p.rule_id} />],
        ["Match sha256", <CopyValue key="s" value={p.match.sha256} />],
        ...(p.match.path ? [["Match path", <CopyValue key="p" value={p.match.path} />] as [string, React.ReactNode]] : []),
        ...(p.match.signer ? [["Match signer", <CopyValue key="g" value={p.match.signer} mono={false} />] as [string, React.ReactNode]] : []),
        ...(p.new_severity ? [["New severity", p.new_severity] as [string, React.ReactNode]] : []),
        ["Expires after", `${p.expires_in_days} days`],
        ["Rationale", p.rationale],
      ]}
    />
  )
}

/** Qualitative AI verdict. Deliberately no score, percentage or severity color: it is a second opinion. */
export function VerdictView({ v, onEvidence, knownEvidence }: { v: Verdict; onEvidence?: (id: string) => void; knownEvidence?: Set<string> }) {
  const unknownRefs = knownEvidence
    ? [...new Set([...v.claims.flatMap((c) => c.evidence_refs), ...v.contrary_evidence.flatMap((c) => c.evidence_refs)])].filter((r) => !knownEvidence.has(r))
    : []
  return (
    <div className="grid gap-1">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-medium">{VERDICT_LABEL[v.verdict]}</span>
        <Tag>{v.confidence} confidence</Tag>
      </div>
      <p className="text-xs leading-relaxed break-words whitespace-pre-wrap">{v.summary}</p>
      {unknownRefs.length > 0 && (
        <p className="text-[11px] text-high">
          Cites evidence that is not part of this investigation: <span className="font-mono">{unknownRefs.join(", ")}</span>
        </p>
      )}
      {v.claims.length > 0 && (
        <>
          <H3>Claims</H3>
          <ul className="grid gap-1.5">
            {v.claims.map((c, i) => (
              <li key={i} className="grid gap-0.5 text-xs">
                <span className="flex items-start gap-2">
                  <Tag tone={c.stance === "contradicts" ? "med" : undefined}>{STANCE_LABEL[c.stance]}</Tag>
                  <span className="break-words">{c.text}</span>
                </span>
                <Refs refs={c.evidence_refs} onEvidence={onEvidence} />
              </li>
            ))}
          </ul>
        </>
      )}
      {v.contrary_evidence.length > 0 && (
        <>
          <H3>Contrary evidence</H3>
          <ul className="grid gap-1.5">
            {v.contrary_evidence.map((c, i) => (
              <li key={i} className="grid gap-0.5 text-xs">
                <span className="break-words">{c.text}</span>
                <Refs refs={c.evidence_refs} onEvidence={onEvidence} />
              </li>
            ))}
          </ul>
        </>
      )}
      {v.unknowns.length > 0 && (
        <>
          <H3>Unknowns</H3>
          <ul className="list-disc pl-4 text-xs">
            {v.unknowns.map((u, i) => (
              <li key={i} className="break-words">
                {u}
              </li>
            ))}
          </ul>
        </>
      )}
      {v.recommendations.length > 0 && (
        <>
          <H3>Recommendations</H3>
          <ul className="grid gap-1 text-xs">
            {v.recommendations.map((r, i) => (
              <li key={i} className="flex items-start gap-2">
                <Tag>{REC_LABEL[r.kind]}</Tag>
                <span className="break-words">{r.text}</span>
              </li>
            ))}
          </ul>
          <p className="mt-1 text-[11px] text-muted-foreground">Sentinel never acts on recommendations by itself.</p>
        </>
      )}
      {v.proposal && (
        <>
          <H3>Proposed rule change</H3>
          <p className="text-[11px] text-muted-foreground">Suggested by the model. Nothing changes unless you preview and accept it in the Rules tab.</p>
          <ProposalSummary p={v.proposal} />
        </>
      )}
    </div>
  )
}

export function AnalysisMeta({ a }: { a: Analysis }) {
  return (
    <>
      <DL
        rows={[
          ["Model", a.model ?? "unknown"],
          ["Provider", a.provider_name ? `${a.provider_name} (${a.provider_id})` : (a.provider_id ?? "unknown")],
          ["Where", a.locality ?? "unknown"],
          ["Depth", a.mode ?? "unknown"],
          ["Prompt version", a.prompt_version ?? "unknown"],
          ["Status", a.status],
          ["Cached", a.cached ? `yes, reused from ${a.cache_source_id ?? "an earlier analysis"} (nothing was sent)` : "no"],
          [
            "Usage",
            a.usage
              ? `${formatTokens(a.usage.input_tokens)} in · ${formatTokens(a.usage.output_tokens)} out · cost ${formatCost(a.usage.cost, a.usage.price_known)}${a.usage.estimated ? " (estimated)" : ""}${a.usage.attempts !== null ? ` · ${a.usage.attempts} attempt(s)` : ""}`
              : "unknown",
          ],
          ...(a.transfer
            ? [["Transfer", `${a.transfer.sent ? "sent" : "not sent"} · ${a.transfer.redacted ? "redacted" : "not redacted"}${a.transfer.approval_id ? ` · approval ${a.transfer.approval_id}` : ""}`] as [string, React.ReactNode]]
            : []),
          ["Evidence digest", <CopyValue key="e" value={a.evidence_digest ?? ""} />],
          ["Analysis id", <CopyValue key="i" value={a.id} />],
        ]}
      />
      {a.failure && (
        <p className="text-xs text-high">
          <span className="font-mono">{a.failure.code}</span>: {a.failure.message}
        </p>
      )}
      {a.validation && a.validation.rejected.length > 0 && (
        <div className="text-[11px] text-med">
          Removed from the model's answer (cited evidence that does not exist):
          <ul className="list-disc pl-4">
            {a.validation.rejected.map((r, i) => (
              <li key={i} className="font-mono">
                {r.path} {r.reason} {r.refs.join(", ")}
              </li>
            ))}
          </ul>
        </div>
      )}
    </>
  )
}

function RefButtons({ refs, onEvidence, known }: { refs: string[]; onEvidence?: (id: string) => void; known?: Set<string> }) {
  return (
    <span className="flex flex-wrap gap-1.5">
      {refs.map((r) =>
        onEvidence && (!known || known.has(r)) ? (
          <button key={r} type="button" onClick={() => onEvidence(r)} className="font-mono text-[10px] text-info hover:underline">
            {r}
          </button>
        ) : (
          <span key={r} className="font-mono text-[10px] text-muted-foreground">
            {r}
          </span>
        ),
      )}
    </span>
  )
}

/** Evidence-scoped chat transcript; all text is plain text, assistant answers are validated before display. */
export function ChatMessages({ messages, onEvidence, known }: { messages: ChatMessage[]; onEvidence?: (id: string) => void; known?: Set<string> }) {
  if (!messages.length) return <Muted>No questions asked yet.</Muted>
  return (
    <ol aria-label="Conversation" className="grid max-h-96 gap-2 overflow-auto rounded-lg border bg-panel p-2.5">
      {messages.map((m) => {
        if (m.role === "user")
          return (
            <li key={m.id} className="grid gap-0.5 text-xs">
              <span className="text-[10px] text-muted-foreground">
                You · {fmtTime(m.created_at)} · {m.model ?? "?"} · {m.status}
              </span>
              <span className="break-words whitespace-pre-wrap">{m.content ?? ""}</span>
              {m.error && <span className="text-high">{m.error.message || m.error.code}</span>}
            </li>
          )
        let answer = null
        try {
          answer = m.answer === null ? null : parse(chatAnswer, m.answer, "$.answer")
        } catch (e) {
          if (!(e instanceof InvalidResponseError)) throw e
        }
        return (
          <li key={m.id} className="grid gap-1 border-l-2 border-med/40 pl-2 text-xs">
            <span className="text-[10px] text-muted-foreground">Model interpretation · {m.model ?? "?"} · {fmtTime(m.created_at)}</span>
            {answer ? (
              <>
                <span className="break-words whitespace-pre-wrap">{answer.answer}</span>
                {answer.evidence_refs.length > 0 ? <RefButtons refs={answer.evidence_refs} onEvidence={onEvidence} known={known} /> : <span className="text-[11px] text-med">No evidence cited.</span>}
                {answer.unknowns.length > 0 && <span className="text-[11px] text-muted-foreground">Unknown: {answer.unknowns.join("; ")}</span>}
              </>
            ) : (
              <span className="text-high">{m.status === "failed" ? m.error?.message || "The answer failed." : "The answer did not pass validation and is not shown."}</span>
            )}
            {m.limitations.map((l, i) => (
              <span key={i} className="text-[10px] text-muted-foreground">
                {l}
              </span>
            ))}
          </li>
        )
      })}
    </ol>
  )
}

const FIELD_LABEL: Record<string, string> = { verdict: "Verdict", confidence: "Confidence", recommendation_kinds: "Recommendation kinds" }

function valueText(field: string, v: unknown): string {
  if (field === "verdict" && typeof v === "string") return VERDICT_LABEL[v as VerdictValue] ?? v
  if (Array.isArray(v)) return v.map(String).join(", ") || "none"
  return typeof v === "string" ? v : JSON.stringify(v)
}

/** Compare Models result: one column per model, disagreements listed, nothing averaged or merged. */
export function CompareView({ summary, label }: { summary: CompareSummary; label: string }) {
  const [items, setItems] = useState<{ ids: string; list: (Analysis | V1Error)[] } | null>(null)
  const ids = summary.analyses.join(",")
  useEffect(() => {
    let live = true
    const ac = new AbortController()
    Promise.all(ids.split(",").filter(Boolean).map((id) => getAnalysis(id, { signal: ac.signal }).catch((e: unknown) => toV1Error(e)))).then((list) => live && setItems({ ids, list }))
    return () => {
      live = false
      ac.abort()
    }
  }, [ids])
  const list = items && items.ids === ids ? items.list : null
  return (
    <section aria-label="Model comparison" className="grid gap-2 rounded-lg border px-3 py-2.5">
      <div className="flex flex-wrap items-center gap-2 text-xs font-medium">
        {label}
        <Tag tone={summary.agreement ? "ok" : "med"}>{summary.agreement ? "verdicts agree" : "models disagree or too few results"}</Tag>
      </div>
      <p className="text-[11px] text-muted-foreground">{summary.note}</p>
      {!list && <Loading label="Loading each model's analysis…" />}
      {list && (
        <div className="grid gap-2" style={{ gridTemplateColumns: `repeat(${Math.max(1, list.length)}, minmax(0, 1fr))` }}>
          {list.map((a, i) => {
            if (!("kind" in a)) return <ErrorNotice key={i} error={a} />
            const r = analysisResult(a)
            return (
              <div key={a.id} className="min-w-0 rounded-md border px-2.5 py-2 text-xs">
                <div className="font-mono text-[11px] break-all text-muted-foreground">
                  {a.provider_name ?? a.provider_id} · {a.model}
                </div>
                {r.kind === "verdict" ? (
                  <>
                    <div className="mt-1 font-medium">{VERDICT_LABEL[r.value.verdict]}</div>
                    <div className="text-muted-foreground">{r.value.confidence} confidence</div>
                    <p className="mt-1 break-words">{r.value.summary}</p>
                    <div className="mt-1 text-[11px] text-muted-foreground">Recommends: {[...new Set(r.value.recommendations.map((x) => x.kind))].join(", ") || "nothing"}</div>
                  </>
                ) : (
                  <div className="mt-1 text-high">{a.failure ? `${a.failure.code}: ${a.failure.message}` : r.kind === "invalid" ? "Result failed validation." : "No result."}</div>
                )}
              </div>
            )
          })}
        </div>
      )}
      {summary.disagreements.length > 0 && (
        <div className="grid gap-1">
          <H3 className="my-0">Where they differ</H3>
          {summary.disagreements.map((d) => (
            <div key={d.field} className="text-xs">
              <span className="font-medium">{FIELD_LABEL[d.field] ?? d.field}:</span>{" "}
              {d.values.map((v, i) => (
                <span key={i} className="mr-3">
                  <span className="font-mono text-muted-foreground">{v.model ?? v.provider_id}</span> {valueText(d.field, v.value)}
                </span>
              ))}
            </div>
          ))}
        </div>
      )}
      {summary.failed.length > 0 && (
        <ul className="text-xs text-high">
          {summary.failed.map((f, i) => (
            <li key={i}>
              {f.provider_id} · {f.model ?? "?"} failed: <span className="font-mono">{f.code}</span>
              {f.reason && ` (${f.reason})`}
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
