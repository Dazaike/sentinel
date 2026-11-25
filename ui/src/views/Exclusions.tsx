import { useState, type FormEvent } from "react"
import { Add01Icon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Spinner } from "@/components/ui/spinner"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, Icon, PageTitle, PlainHead, SectionTitle } from "@/components/common"
import { KIND_LABEL, RemoveExclusionButton, useExclusions } from "@/components/exclusions"
import { fmtTime } from "@/lib/format"
import type { Exclusion, ExclusionKind, ModuleSummary } from "@/lib/types"

const PLACEHOLDER: Record<ExclusionKind, string> = {
  process: "C:\\Path\\to\\app.exe or app.exe",
  ip: "203.0.113.7",
  host: "updates.example.com or *.example.com",
  port: "443",
  finding: "Finding text or table row key",
}

function AddForm({ modules }: { modules: ModuleSummary[] }) {
  const { add } = useExclusions()
  const [kind, setKind] = useState<ExclusionKind>("process")
  const [value, setValue] = useState("")
  const [module, setModule] = useState("")
  const [note, setNote] = useState("")
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setSaving(true)
    const r = await add({ kind, value: value.trim(), module: kind === "finding" ? module || null : null, note: note.trim() })
    setSaving(false)
    if (!r.ok) {
      setError(r.msg ?? "Could not add the exclusion.")
      return
    }
    setError(null)
    setValue("")
    setNote("")
  }

  return (
    <form onSubmit={submit} className="rounded-lg border bg-panel p-4">
      <div className="flex flex-wrap items-end gap-3">
        <div className="grid gap-1.5">
          <Label htmlFor="add-kind">Kind</Label>
          <Select value={kind} onValueChange={(v) => setKind(v as ExclusionKind)}>
            <SelectTrigger id="add-kind" className="w-32">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {(Object.keys(KIND_LABEL) as ExclusionKind[]).map((k) => (
                <SelectItem key={k} value={k}>
                  {KIND_LABEL[k]}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        {kind === "finding" && (
          <div className="grid gap-1.5">
            <Label htmlFor="add-module">Module</Label>
            <Select value={module} onValueChange={setModule}>
              <SelectTrigger id="add-module" className="w-56">
                <SelectValue placeholder="Choose a scan module" />
              </SelectTrigger>
              <SelectContent>
                {modules.map((m) => (
                  <SelectItem key={m.id} value={m.id}>
                    {m.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        )}
        <div className="grid min-w-64 flex-1 gap-1.5">
          <Label htmlFor="add-value">Value</Label>
          <Input
            id="add-value"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder={PLACEHOLDER[kind]}
            inputMode={kind === "port" ? "numeric" : undefined}
            className="font-mono"
            autoComplete="off"
          />
        </div>
        <div className="grid w-56 gap-1.5">
          <Label htmlFor="add-note">Note (optional)</Label>
          <Input id="add-note" value={note} onChange={(e) => setNote(e.target.value)} maxLength={200} autoComplete="off" />
        </div>
        <Button type="submit" disabled={saving || !value.trim() || (kind === "finding" && !module)}>
          {saving ? <Spinner className="size-3.5" /> : <Icon icon={Add01Icon} className="size-3.5" />}
          Add exclusion
        </Button>
      </div>
      {error && (
        <p role="alert" className="mt-2.5 text-xs text-high">
          {error}
        </p>
      )}
    </form>
  )
}

export function ExclusionsView({ exclusions, modules }: { exclusions: Exclusion[]; modules: ModuleSummary[] }) {
  const modName = (id: string | null) => (id ? (modules.find((m) => m.id === id)?.name ?? id) : "")
  const rows = [...exclusions].sort((a, b) => b.created.localeCompare(a.created))
  return (
    <div className="h-full overflow-auto px-6 pt-5 pb-10">
      <PageTitle title="Exclusions">Exclusions hide matching items from flags and counts, but those items stay visible, dimmed, so you can still inspect them.</PageTitle>
      <AddForm modules={modules} />

      <SectionTitle>
        All exclusions <span className="tnum font-mono text-xs font-normal text-muted-foreground">{rows.length}</span>
      </SectionTitle>
      <Table className="table-fixed" containerClassName="overflow-visible">
        <TableHeader className={headerClass}>
          <TableRow className="hover:bg-transparent">
            <PlainHead className="w-20">Kind</PlainHead>
            <PlainHead>Value</PlainHead>
            <PlainHead className="w-[16%]">Module</PlainHead>
            <PlainHead className="w-[20%]">Note</PlainHead>
            <PlainHead className="w-32">Created</PlainHead>
            <PlainHead className="w-24">
              <span className="sr-only">Actions</span>
            </PlainHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((e) => (
            <TableRow key={e.id} className="[&>td]:px-2 [&>td]:py-1.5">
              <TableCell>{KIND_LABEL[e.kind]}</TableCell>
              <TableCell className="truncate font-mono" title={e.value}>
                {e.value}
              </TableCell>
              <TableCell className="truncate text-muted-foreground">{modName(e.module)}</TableCell>
              <TableCell className="truncate text-muted-foreground" title={e.note || undefined}>
                {e.note}
              </TableCell>
              <TableCell className="text-muted-foreground">{fmtTime(e.created)}</TableCell>
              <TableCell className="text-right">
                <RemoveExclusionButton id={e.id} size="sm" label="Remove" />
              </TableCell>
            </TableRow>
          ))}
          {!rows.length && (
            <TableRow>
              <TableCell colSpan={6} className="py-4 text-muted-foreground">
                No exclusions yet. Exclude a process, connection, or finding from the inspector, or add one above.
              </TableCell>
            </TableRow>
          )}
        </TableBody>
      </Table>
    </div>
  )
}
