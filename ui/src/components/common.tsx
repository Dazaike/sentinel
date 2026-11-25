import type { ReactNode } from "react"
import { HugeiconsIcon, type IconSvgElement } from "@hugeicons/react"
import { ArrowDown01Icon, ArrowUp01Icon, Search01Icon } from "@hugeicons/core-free-icons"
import { Input } from "@/components/ui/input"
import { Switch } from "@/components/ui/switch"
import { TableHead } from "@/components/ui/table"
import { cn } from "@/lib/utils"
import type { SortState } from "@/lib/types"

export function Icon({ icon, className }: { icon: IconSvgElement; className?: string }) {
  return <HugeiconsIcon icon={icon} strokeWidth={1.75} aria-hidden="true" className={cn("size-4 shrink-0", className)} />
}

export function PageTitle({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="mb-4">
      <h1 className="text-lg font-medium tracking-tight">{title}</h1>
      {children && <p className="mt-1 max-w-3xl text-[13px] text-muted-foreground">{children}</p>}
    </div>
  )
}

export function SectionTitle({ children, className }: { children: ReactNode; className?: string }) {
  return <h2 className={cn("mt-7 mb-2.5 flex items-center gap-3 text-[13px] font-medium", className)}>{children}</h2>
}

export function ToggleLabel({ checked, onChange, children }: { checked: boolean; onChange: (v: boolean) => void; children: ReactNode }) {
  return (
    <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground select-none">
      <Switch checked={checked} onCheckedChange={onChange} />
      {children}
    </label>
  )
}

export function FilterBar({
  q,
  onQ,
  placeholder,
  flaggedOnly,
  onFlaggedOnly,
  count,
}: {
  q: string
  onQ: (v: string) => void
  placeholder: string
  flaggedOnly: boolean
  onFlaggedOnly: (v: boolean) => void
  count: string
}) {
  return (
    <div className="flex flex-wrap items-center gap-4 border-b px-5 py-3">
      <div className="relative w-80">
        <Icon icon={Search01Icon} className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
        <Input type="search" aria-label={placeholder} placeholder={placeholder} value={q} onChange={(e) => onQ(e.target.value)} className="pl-7" />
      </div>
      <ToggleLabel checked={flaggedOnly} onChange={onFlaggedOnly}>
        Flagged only
      </ToggleLabel>
      <span className="tnum font-mono text-[11px] text-muted-foreground">{count}</span>
    </div>
  )
}

export function SortHead({
  col,
  sort,
  onSort,
  className,
  children,
}: {
  col: string
  sort: SortState
  onSort: (col: string) => void
  className?: string
  children?: ReactNode
}) {
  const active = sort[0] === col
  return (
    <TableHead
      aria-sort={active ? (sort[1] > 0 ? "ascending" : "descending") : "none"}
      className={cn("h-8 px-2 text-[11px] font-normal text-muted-foreground", className)}
    >
      <button
        type="button"
        onClick={() => onSort(col)}
        aria-label={children ? undefined : "Sort by severity"}
        className={cn("inline-flex items-center gap-1 rounded-sm hover:text-foreground", active && "text-foreground")}
      >
        {children}
        {active && <Icon icon={sort[1] > 0 ? ArrowUp01Icon : ArrowDown01Icon} className="size-3" />}
      </button>
    </TableHead>
  )
}

export function PlainHead({ className, children }: { className?: string; children?: ReactNode }) {
  return <TableHead className={cn("h-8 px-2 text-[11px] font-normal text-muted-foreground", className)}>{children}</TableHead>
}

/** Row classes shared by every clickable data table. */
export const rowClass = "cursor-pointer data-[state=selected]:bg-selected hover:data-[state=selected]:bg-selected [&>td]:px-2 [&>td]:py-1.5"
/** Excluded live items stay listed but recede: no severity color, dimmed text. */
export const excludedRowClass = "text-muted-foreground [&>td]:opacity-60"
export const headerClass = "sticky top-0 z-10 bg-background shadow-[inset_0_-1px_0_var(--border)] [&_tr]:border-b-0"
