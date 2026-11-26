/**
 * Small building blocks shared by the investigation features. Every value that may come from a sample,
 * a provider or a model is rendered as React text (escaped); nothing here renders HTML or fetches
 * external resources.
 */
import { useId, useState, type ReactNode } from "react"
import { Alert02Icon, ArrowLeft01Icon, ArrowRight01Icon, Copy01Icon, Tick02Icon } from "@hugeicons/core-free-icons"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { Icon } from "@/components/common"
import { hasBidiControls } from "@/lib/jsx/display"
import { describeError } from "@/lib/v1/errors"
import { LOCALITY_LABEL } from "@/lib/v1/present"
import { cn } from "@/lib/utils"

export function ErrorNotice({ error, onRetry, className }: { error: unknown; onRetry?: () => void; className?: string }) {
  const d = describeError(error)
  return (
    <div role="alert" className={cn("my-2 flex items-start gap-2.5 rounded-lg border border-high/40 bg-high/6 px-3 py-2.5", className)}>
      <Icon icon={Alert02Icon} className="mt-0.5 size-3.5 text-high" />
      <div className="min-w-0 flex-1">
        <div className="text-xs font-medium">{d.title}</div>
        <div className="mt-0.5 text-xs break-words text-muted-foreground">{d.message}</div>
        {d.fields.length > 0 && (
          <ul className="mt-1 grid gap-0.5 text-[11px] text-muted-foreground">
            {d.fields.map((f, i) => (
              <li key={i} className="break-words">
                <span className="font-mono text-foreground">{f.code}</span>
                {f.path && <span className="font-mono"> {f.path}</span>}
                {f.message && `: ${f.message}`}
              </li>
            ))}
          </ul>
        )}
        <div className="mt-1 font-mono text-[10px] text-muted-foreground">
          {d.code}
          {d.reason && ` (${d.reason})`}
          {d.requestId && ` · ${d.requestId}`}
        </div>
      </div>
      {onRetry && (
        <Button variant="outline" size="sm" onClick={onRetry}>
          Retry
        </Button>
      )}
    </div>
  )
}

export function Loading({ label = "Loading…" }: { label?: string }) {
  return (
    <p className="flex items-center gap-2 py-3 text-xs text-muted-foreground">
      <Spinner className="size-3.5" />
      {label}
    </p>
  )
}

export function Muted({ children, className }: { children: ReactNode; className?: string }) {
  return <p className={cn("py-2 text-xs text-muted-foreground", className)}>{children}</p>
}

/** A capability that cannot be used right now, with the reason. */
export function Unavailable({ title, reason }: { title: string; reason: ReactNode }) {
  return (
    <div className="my-3 rounded-lg border border-dashed px-4 py-3.5">
      <div className="text-xs font-medium">{title}</div>
      <div className="mt-1 text-xs text-muted-foreground">{reason}</div>
    </div>
  )
}

export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [done, setDone] = useState(false)
  return (
    <Button
      type="button"
      variant="ghost"
      size="icon-xs"
      aria-label={done ? "Copied" : label}
      title={done ? "Copied" : label}
      className="text-muted-foreground"
      onClick={async (e) => {
        e.stopPropagation()
        try {
          await navigator.clipboard.writeText(value)
          setDone(true)
          setTimeout(() => setDone(false), 1200)
        } catch {
          setDone(false)
        }
      }}
    >
      <Icon icon={done ? Tick02Icon : Copy01Icon} className="size-3" />
    </Button>
  )
}

/**
 * Untrusted value as selectable, copyable text. Never a link. Bidi controls are displayed as `⟨U+XXXX⟩` (JSX runtime,
 * QA-37); Copy copies the exact value, which the label then says.
 */
export function CopyValue({ value, mono = true, className }: { value: string; mono?: boolean; className?: string }) {
  const controls = hasBidiControls(value)
  return (
    <span className={cn("inline-flex max-w-full items-start gap-1", className)}>
      <span className={cn("min-w-0 break-all", mono && "font-mono")}>{value}</span>
      {controls && (
        <span className="shrink-0 font-sans text-[10px] text-high" title="This value contains text-direction control characters, shown here as ⟨U+…⟩. Copy copies the exact value including them.">
          direction controls
        </span>
      )}
      {value && <CopyButton value={value} label={controls ? "Copy exact value (includes the direction controls)" : undefined} />}
    </span>
  )
}

export function DL({ rows, labelWidth = "w-28" }: { rows: [string, ReactNode][]; labelWidth?: string }) {
  return (
    <dl className="my-2 grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className={cn("text-xs text-muted-foreground", labelWidth)}>{k}</dt>
          <dd className="min-w-0 text-xs break-words">{v}</dd>
        </div>
      ))}
    </dl>
  )
}

export function H3({ children, className }: { children: ReactNode; className?: string }) {
  return <h3 className={cn("mt-5 mb-2 flex items-center gap-2 text-xs font-medium", className)}>{children}</h3>
}

export function Tag({ children, tone, className }: { children: ReactNode; tone?: "high" | "med" | "ok" | "info"; className?: string }) {
  return (
    <Badge
      variant="outline"
      className={cn(
        "h-4.5 rounded-sm px-1.5 font-mono text-[10px] font-normal",
        tone === "high" && "border-high/40 text-high",
        tone === "med" && "border-med/40 text-med",
        tone === "ok" && "border-ok/40 text-ok",
        tone === "info" && "border-info/40 text-info",
        className,
      )}
    >
      {children}
    </Badge>
  )
}

export function LocalityTag({ locality }: { locality: "local" | "cloud" | "mixed" }) {
  return (
    <Tag tone={locality === "cloud" ? "med" : "ok"} className="uppercase">
      <span className="sr-only">{LOCALITY_LABEL[locality]}</span>
      <span aria-hidden="true">{locality}</span>
    </Tag>
  )
}

/** Opaque JSON as escaped, bounded text. */
export function JsonText({ value, max = 20_000, className }: { value: unknown; max?: number; className?: string }) {
  let s: string
  try {
    s = JSON.stringify(value, null, 2) ?? "null"
  } catch {
    s = String(value)
  }
  const cut = s.length > max
  return (
    <pre className={cn("max-h-80 overflow-auto rounded-md border bg-panel px-2.5 py-2 font-mono text-[11px] leading-normal whitespace-pre-wrap break-all", className)}>
      {cut ? s.slice(0, max) : s}
      {cut && `\n… ${s.length - max} more characters not shown`}
    </pre>
  )
}

/** Owner-supplied limitations, always visible next to what they qualify. */
export function Limitations({ items, className }: { items: readonly string[]; className?: string }) {
  if (!items.length) return null
  return (
    <ul className={cn("my-1 grid gap-0.5 text-[11px] text-muted-foreground", className)} aria-label="Limitations">
      {items.map((l, i) => (
        <li key={i} className="break-words">
          {l}
        </li>
      ))}
    </ul>
  )
}

/** Untrusted multi-line text (sample, tool or model output) as escaped, bounded monospace text with a visible label. */
export function UntrustedText({ label, text, max = 200_000, className }: { label: string; text: string; max?: number; className?: string }) {
  const id = useId()
  const cut = text.length > max
  return (
    <figure className={cn("my-2", className)}>
      <figcaption id={id} className="mb-1 flex items-center gap-1.5 text-[11px] font-medium text-med">
        <Icon icon={Alert02Icon} className="size-3" />
        {label}
      </figcaption>
      <pre aria-labelledby={id} tabIndex={0} className="max-h-[32rem] overflow-auto rounded-md border bg-panel px-2.5 py-2 font-mono text-[11px] leading-normal whitespace-pre">
        {cut ? text.slice(0, max) : text}
        {cut && `\n… ${text.length - max} more characters not shown`}
      </pre>
    </figure>
  )
}

export function Pager({
  offset,
  limit,
  total,
  count,
  onOffset,
  label = "items",
}: {
  offset: number
  limit: number
  total: number | null | undefined
  count: number
  onOffset: (o: number) => void
  label?: string
}) {
  const hasNext = total === null || total === undefined ? count >= limit : offset + count < total
  if (offset === 0 && !hasNext) return total ? <Muted>{`${total} ${label}`}</Muted> : null
  return (
    <nav aria-label={`Pages of ${label}`} className="flex items-center gap-2 py-2 text-xs text-muted-foreground">
      <Button variant="outline" size="sm" disabled={offset === 0} onClick={() => onOffset(Math.max(0, offset - limit))} aria-label="Previous page">
        <Icon icon={ArrowLeft01Icon} className="size-3" />
      </Button>
      <span className="tnum font-mono">
        {count ? `${offset + 1}–${offset + count}` : "0"}
        {total !== null && total !== undefined && ` of ${total}`}
      </span>
      <Button variant="outline" size="sm" disabled={!hasNext} onClick={() => onOffset(offset + limit)} aria-label="Next page">
        <Icon icon={ArrowRight01Icon} className="size-3" />
      </Button>
    </nav>
  )
}

export function Field({ label, hint, children, className }: { label: string; hint?: ReactNode; children: (id: string) => ReactNode; className?: string }) {
  const id = useId()
  return (
    <div className={cn("grid gap-1.5", className)}>
      <label htmlFor={id} className="text-xs font-medium">
        {label}
      </label>
      {children(id)}
      {hint && <p className="text-[11px] text-muted-foreground">{hint}</p>}
    </div>
  )
}

export const textareaClass =
  "min-h-16 w-full rounded-md border border-input bg-input/30 px-2 py-1.5 text-xs/relaxed outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/30 disabled:opacity-50"

export const nativeSelectClass =
  "h-7 rounded-md border border-input bg-input/30 px-2 text-xs outline-none focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/30 disabled:opacity-50"

/** Determinate bar for a measured fraction; otherwise an explicit "not measurable" state (no fake motion). */
export function ProgressBar({ value, label }: { value: number | null; label: string }) {
  if (value === null)
    return (
      <div role="progressbar" aria-label={label} aria-valuetext="Progress not measurable" className="flex items-center gap-2 text-[11px] text-muted-foreground">
        <div className="h-1.5 flex-1 rounded-full bg-[repeating-linear-gradient(90deg,var(--muted)_0_6px,transparent_6px_10px)]" />
        not measurable
      </div>
    )
  const pct = Math.round(value * 100)
  return (
    <div role="progressbar" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={pct} className="flex items-center gap-2 text-[11px] text-muted-foreground">
      <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
        <div className="h-full bg-info" style={{ width: `${pct}%` }} />
      </div>
      <span className="tnum w-9 text-right font-mono">{pct}%</span>
    </div>
  )
}
