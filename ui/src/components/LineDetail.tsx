import { useState, type ReactNode } from "react"
import { ArrowRight01Icon, FileSearchIcon, InvestigationIcon, SearchVisualIcon, TestTube01Icon, ViewOffSlashIcon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { Icon } from "@/components/common"
import { useDialogs } from "@/components/confirm"
import { SevBadge } from "@/components/sev"
import { extractEntities, isProgramPath, splitLine } from "@/lib/entities"
import { cn } from "@/lib/utils"
import type { FlagTuple } from "@/lib/types"
import { createInvestigation, registerArtifact } from "@/lib/v1/api"
import { describeError } from "@/lib/v1/errors"
import { findingTarget, type TargetResult } from "@/features/investigations/targets"
import { useExplain } from "@/features/investigations/explainContext"
import { useAppNav } from "@/features/shared/nav"
import { CopyValue } from "@/features/shared/kit"

export interface LineDetailProps {
  /** Scan module id; only used to build a finding target when `target` is not given. */
  moduleId?: string
  moduleName: string
  /** The line as the scan printed it (text modules) or the row key (table modules). */
  text: string
  /** Text that identifies the finding to the server (flag text or row key); defaults to `text`. */
  findingKey?: string
  flags: FlagTuple[]
  section?: string
  /** Table rows: column name and cell value, shown as a small list instead of the raw line. */
  cells?: { name: string; value: string }[]
  onExclude?: () => void
  /** Overrides the investigation target (live processes and connections). */
  target?: () => TargetResult
  /** Extra button that jumps to the item in its own screen. */
  open?: { label: string; run: () => void }
  /** Label for the primary button. */
  investigateLabel?: string
  className?: string
}

function Row({ label, children, actions }: { label: string; children: ReactNode; actions?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 py-1">
      <span className="w-20 shrink-0 text-[11px] text-muted-foreground">{label}</span>
      <span className="min-w-0 flex-1 text-xs">{children}</span>
      {actions && <span className="flex flex-wrap gap-1.5">{actions}</span>}
    </div>
  )
}

/**
 * Expanded view of one line of scan output: what rules said about it, the things inside it (files, hashes, addresses)
 * and one-click ways to dig in. Everything shown is untrusted text; every action is a click that starts an
 * investigation or opens another screen, never something that changes the system.
 */
export function LineDetail({ moduleId = "", moduleName, text, findingKey, flags, section, cells, onExclude, target, open, investigateLabel = "Investigate this line", className }: LineDetailProps) {
  const { explain, busy } = useExplain()
  const nav = useAppNav()
  const { notify } = useDialogs()
  const [working, setWorking] = useState<string | null>(null)
  const joined = cells ? cells.map((c) => c.value).join("  ") : text
  const ent = extractEntities(joined)
  const kv = cells ? null : splitLine(text)

  const withFile = async (path: string, then: (artifactId: string) => Promise<void>, what: string) => {
    setWorking(path + what)
    try {
      const art = await registerArtifact(path)
      await then(art.id)
    } catch (e) {
      const d = describeError(e)
      await notify({
        title: d.code === "not_found" ? "File not found" : `Could not ${what}`,
        description: d.code === "not_found" ? `${path} is not on disk any more (or it is a path Windows expands, like %windir%).` : d.message,
      })
    } finally {
      setWorking(null)
    }
  }

  const investigateFile = (path: string) =>
    withFile(
      path,
      async (artifactId) => {
        const inv = await createInvestigation({ type: "artifact", artifact_id: artifactId })
        nav.openInvestigation(inv.id)
      },
      "investigate this file",
    )

  return (
    <div className={cn("rounded-md border bg-background/60 px-3.5 py-3 font-sans whitespace-normal animate-in fade-in slide-in-from-top-1 duration-200 motion-reduce:animate-none", className)}>
      <Row label="Where">
        <span className="font-medium">{moduleName}</span>
        {section && <span className="text-muted-foreground"> · {section.toLowerCase()}</span>}
      </Row>
      <Row label="Rules said">
        {flags.length ? (
          <span className="flex flex-col gap-1">
            {flags.map(([sev, why], i) => (
              <span key={i} className="flex items-center gap-2">
                <SevBadge sev={sev} />
                {why}
              </span>
            ))}
          </span>
        ) : (
          <span className="text-muted-foreground">No rule flagged this line. That does not mean it is safe, only that nothing obvious matched.</span>
        )}
      </Row>
      {cells ? (
        <div className="py-1">
          <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-0.5">
            {cells
              .filter((c) => c.value)
              .map((c, i) => (
                <div key={i} className="contents">
                  <dt className="text-[11px] text-muted-foreground">{c.name}</dt>
                  <dd className="min-w-0 text-xs">
                    <CopyValue value={c.value} />
                  </dd>
                </div>
              ))}
          </dl>
        </div>
      ) : kv ? (
        <>
          <Row label="Name">
            <CopyValue value={kv.name} />
          </Row>
          <Row label={kv.sep === "->" ? "Points to" : "Value"}>
            <CopyValue value={kv.value} />
          </Row>
        </>
      ) : (
        <Row label="Line">
          <CopyValue value={text.trim()} />
        </Row>
      )}

      {ent.paths.map((p) => (
        <Row
          key={p}
          label="File"
          actions={
            <>
              <Button size="sm" variant="outline" disabled={working !== null} onClick={() => void investigateFile(p)}>
                {working === p + "investigate this file" ? <Spinner className="size-3" /> : <Icon icon={FileSearchIcon} className="size-3" />}
                Investigate file
              </Button>
              {isProgramPath(p) && (
                <Button
                  size="sm"
                  variant="outline"
                  disabled={working !== null}
                  onClick={() => void withFile(p, async (id) => nav.openSandbox(id), "open it in the sandbox")}
                >
                  <Icon icon={TestTube01Icon} className="size-3" />
                  Run in sandbox
                </Button>
              )}
            </>
          }
        >
          <CopyValue value={p} />
        </Row>
      ))}
      {ent.hashes.map((h) => (
        <Row
          key={h}
          label={h.length === 64 ? "SHA-256" : h.length === 40 ? "SHA-1" : "MD5"}
          actions={
            <Button size="sm" variant="outline" onClick={() => nav.newInvestigation({ mode: "ask", query: `What is the file with hash ${h}? Is it known or on this PC?` })}>
              <Icon icon={SearchVisualIcon} className="size-3" />
              Look for it
            </Button>
          }
        >
          <CopyValue value={h} />
        </Row>
      ))}
      {[...ent.urls, ...ent.ips].map((v) => (
        <Row
          key={v}
          label={v.startsWith("http") ? "Address" : "IP address"}
          actions={
            <Button size="sm" variant="outline" onClick={() => nav.newInvestigation({ mode: "ask", query: `What on this PC talks to ${v}?` })}>
              <Icon icon={SearchVisualIcon} className="size-3" />
              What uses this?
            </Button>
          }
        >
          <CopyValue value={v} />
        </Row>
      ))}
      {ent.regKeys.map((k) => (
        <Row key={k} label="Registry key">
          <CopyValue value={k} />
        </Row>
      ))}

      <div className="mt-2.5 flex flex-wrap gap-2 border-t pt-2.5">
        <Button disabled={busy} onClick={() => void explain(target ? target() : findingTarget(moduleId, findingKey ?? text.trim()))}>
          {busy ? <Spinner className="size-3.5" /> : <Icon icon={InvestigationIcon} className="size-3.5" />}
          {investigateLabel}
        </Button>
        {open && (
          <Button variant="outline" onClick={open.run}>
            <Icon icon={ArrowRight01Icon} className="size-3.5" />
            {open.label}
          </Button>
        )}
        <Button variant="outline" onClick={() => nav.newInvestigation({ mode: "ask", query: `Explain this ${moduleName} entry and tell me if it looks safe: ${text.trim().slice(0, 300)}` })}>
          <Icon icon={SearchVisualIcon} className="size-3.5" />
          Ask about it
        </Button>
        {onExclude && (
          <Button variant="outline" onClick={onExclude}>
            <Icon icon={ViewOffSlashIcon} className="size-3.5" />
            Exclude
          </Button>
        )}
      </div>
    </div>
  )
}
