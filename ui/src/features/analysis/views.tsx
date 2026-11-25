import { Fragment } from "react"
import { CopyButton, CopyValue, DL, H3, Tag } from "@/features/shared/kit"
import { formatCost, formatTokens, previewSummary, segmentRedactions, VERDICT_LABEL } from "@/lib/v1/present"
import type { Analysis, Proposal, TransferPreview, Verdict } from "@/lib/v1/types"

/** Exact redacted payload the server would send, rendered as plain text with placeholders marked. */
export function TransferPreviewView({ preview }: { preview: TransferPreview }) {
  const s = previewSummary(preview)
  return (
    <div className="grid gap-2">
      <DL
        rows={[
          ["Payload digest", <CopyValue key="d" value={s.digest} />],
          ["Size", `${s.bytes.toLocaleString("en-US")} bytes · ${s.lines} lines · ${s.placeholders} redaction marks`],
          ["Fields sent", s.sent.length ? s.sent.join(", ") : "none"],
          ["Fields redacted", s.redacted.length ? s.redacted.join(", ") : "none"],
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
    <DL
      rows={[
        ["Model", a.model ?? "unknown"],
        ["Provider", a.provider_id ?? "unknown"],
        ["Prompt version", a.prompt_version ?? "unknown"],
        ["Cached", a.cached ? "yes, reused for the same evidence and settings" : "no"],
        [
          "Usage",
          a.usage
            ? `${formatTokens(a.usage.input_tokens)} in · ${formatTokens(a.usage.output_tokens)} out · cost ${formatCost(a.usage.cost, a.usage.price_known)}`
            : "unknown",
        ],
        ["Evidence digest", <CopyValue key="e" value={a.evidence_digest ?? ""} />],
        ["Analysis id", <CopyValue key="i" value={a.id} />],
      ]}
    />
  )
}
