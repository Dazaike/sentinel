import { createContext, useContext, useRef, useState, type FormEvent, type ReactNode } from "react"
import { Undo02Icon, ViewOffSlashIcon } from "@hugeicons/core-free-icons"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Spinner } from "@/components/ui/spinner"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { Icon } from "@/components/common"
import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import type { ExclusionKind, ExclusionRef } from "@/lib/types"

export const KIND_LABEL: Record<ExclusionKind, string> = { process: "Process", ip: "IP", host: "Host", port: "Port", finding: "Finding" }

export interface NewExclusion {
  kind: ExclusionKind
  value: string
  module?: string | null
  note?: string
}

export interface ExcludeRequest extends NewExclusion {
  /** Dialog title, e.g. "Exclude process". */
  title: string
  /** Let the user edit the value before saving (host suffixes like *.example.com). */
  editable?: boolean
  hint?: ReactNode
}

type Result = { ok: boolean; msg?: string }

interface ExclusionsApi {
  add: (e: NewExclusion) => Promise<Result>
  exclude: (r: ExcludeRequest) => void
  remove: (id: string) => Promise<void>
}

const Ctx = createContext<ExclusionsApi | null>(null)

export function useExclusions() {
  const v = useContext(Ctx)
  if (!v) throw new Error("useExclusions needs ExclusionsProvider")
  return v
}

/** Owns every exclusion mutation; `onChanged` refreshes live data so flags update at once. */
export function ExclusionsProvider({ onChanged, children }: { onChanged: () => void; children: ReactNode }) {
  const [req, setReq] = useState<ExcludeRequest | null>(null)
  const [value, setValue] = useState("")
  const [note, setNote] = useState("")
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const changed = useRef(onChanged)
  changed.current = onChanged

  const [ctx] = useState<ExclusionsApi>(() => {
    const add = async (e: NewExclusion): Promise<Result> => {
      try {
        const r = await api<Result>("/api/exclusions", { kind: e.kind, value: e.value, module: e.module ?? null, note: e.note ?? "" })
        if (r.ok) changed.current()
        return r.ok ? r : { ok: false, msg: r.msg || "The server rejected this exclusion." }
      } catch {
        return { ok: false, msg: "Sentinel is not reachable." }
      }
    }
    return {
      add,
      exclude: (r) => {
        setReq(r)
        setValue(r.value)
        setNote("")
        setError(null)
      },
      remove: async (id) => {
        try {
          await api("/api/exclusions/delete", { id })
        } finally {
          changed.current()
        }
      },
    }
  })

  const submit = async (ev: FormEvent) => {
    ev.preventDefault()
    if (!req) return
    setSaving(true)
    const r = await ctx.add({ kind: req.kind, value: value.trim(), module: req.module, note: note.trim() })
    setSaving(false)
    if (r.ok) setReq(null)
    else setError(r.msg ?? "Could not add the exclusion.")
  }

  return (
    <Ctx.Provider value={ctx}>
      {children}
      <Dialog open={req !== null} onOpenChange={(o) => !o && setReq(null)}>
        <DialogContent className="sm:max-w-md">
          <form onSubmit={submit} className="grid gap-4">
            <DialogHeader>
              <DialogTitle>{req?.title}</DialogTitle>
              <DialogDescription>
                It stays visible but dimmed, and stops counting toward flags and totals. You can remove the exclusion at any time.
              </DialogDescription>
            </DialogHeader>
            <div className="grid gap-1.5">
              <Label htmlFor="excl-value">{req ? KIND_LABEL[req.kind] : ""}</Label>
              {req?.editable ? (
                <Input id="excl-value" value={value} onChange={(e) => setValue(e.target.value)} className="font-mono" autoComplete="off" />
              ) : (
                <div id="excl-value" className="rounded-md border bg-input/20 px-2 py-1.5 font-mono text-xs break-all">
                  {value}
                </div>
              )}
              {req?.hint && <p className="text-xs text-muted-foreground">{req.hint}</p>}
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="excl-note">Note (optional)</Label>
              <Input id="excl-note" value={note} onChange={(e) => setNote(e.target.value)} maxLength={200} placeholder="Why this is safe" autoComplete="off" />
            </div>
            {error && (
              <p role="alert" className="text-xs text-high">
                {error}
              </p>
            )}
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setReq(null)}>
                Cancel
              </Button>
              <Button type="submit" disabled={saving || !value.trim()}>
                {saving && <Spinner className="size-3.5" />}
                Exclude
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </Ctx.Provider>
  )
}

export function ExcludedTag({ className }: { className?: string }) {
  return (
    <Badge variant="outline" className={cn("h-4 rounded-sm px-1 font-mono text-[10px] font-normal text-muted-foreground", className)}>
      excluded
    </Badge>
  )
}

/** Small icon action used on finding rows. */
export function ExcludeIconButton({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          aria-label={label}
          className="text-muted-foreground"
          onClick={(e) => {
            e.stopPropagation()
            onClick()
          }}
        >
          <Icon icon={ViewOffSlashIcon} className="size-3.5" />
        </Button>
      </TooltipTrigger>
      <TooltipContent>{label}</TooltipContent>
    </Tooltip>
  )
}

export function RemoveExclusionButton({ id, size = "default", label = "Remove exclusion" }: { id: string; size?: "default" | "sm"; label?: string }) {
  const { remove } = useExclusions()
  const [busy, setBusy] = useState(false)
  return (
    <Button
      type="button"
      variant="outline"
      size={size}
      disabled={busy}
      onClick={async (e) => {
        e.stopPropagation()
        setBusy(true)
        try {
          await remove(id)
        } finally {
          setBusy(false)
        }
      }}
    >
      {busy ? <Spinner className="size-3" /> : <Icon icon={Undo02Icon} className="size-3" />}
      {label}
    </Button>
  )
}

/** Inspector notice for an excluded process or connection. */
export function ExcludedNotice({ excl }: { excl: ExclusionRef }) {
  return (
    <div className="my-3 flex flex-col gap-2 rounded-lg border px-3 py-2.5">
      <div className="flex items-center gap-2">
        <Badge variant="secondary" className="rounded-sm">
          Excluded
        </Badge>
        <span className="text-xs text-muted-foreground">by {KIND_LABEL[excl.kind].toLowerCase()} rule</span>
      </div>
      <div className="font-mono text-xs break-all">{excl.value}</div>
      <div>
        <RemoveExclusionButton id={excl.id} />
      </div>
    </div>
  )
}
