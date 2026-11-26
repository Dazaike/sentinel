import { useState, type ReactNode } from "react"
import { Cancel01Icon, FolderOpenIcon, LinkSquare02Icon, SecurityCheckIcon, ViewOffSlashIcon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Separator } from "@/components/ui/separator"
import { Spinner } from "@/components/ui/spinner"
import { Icon } from "@/components/common"
import { ExcludedNotice, ExcludeIconButton, useExclusions } from "@/components/exclusions"
import { SevBadge, SevCounts } from "@/components/sev"
import { api } from "@/lib/api"
import { connKey, fmtTime, mb, SEVN } from "@/lib/format"
import type { Conn, FlagTuple, Live, ModuleDetail, ModuleSummary, Proc, Selection, View } from "@/lib/types"
import { ExplainButton } from "@/features/investigations/explain"
import { connTarget, findingTarget, procTarget } from "@/features/investigations/targets"

/** Flags as badges; `dim` renders the flags an exclusion suppressed. */
function FlagList({ flags, dim }: { flags: FlagTuple[]; dim?: boolean }) {
  return (
    <div className={dim ? "my-3 flex flex-col gap-1.5 opacity-55" : "my-3 flex flex-col gap-1.5"}>
      {flags.map(([s, w], i) => (
        <div key={i} className="flex items-start gap-2">
          <SevBadge sev={s} className="mt-px" />
          <span className={dim ? "line-through decoration-muted-foreground/60" : undefined}>{w}</span>
        </div>
      ))}
    </div>
  )
}

function Kind({ children }: { children: ReactNode }) {
  return <div className="mb-1 font-mono text-[11px] text-muted-foreground">{children}</div>
}

function Title({ children, mono }: { children: ReactNode; mono?: boolean }) {
  return <div className={mono ? "font-mono text-[15px] font-medium break-all" : "text-[15px] font-medium break-all"}>{children}</div>
}

function KV({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="my-3.5 grid grid-cols-[84px_minmax(0,1fr)] gap-x-3 gap-y-1.5">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-xs text-muted-foreground">{k}</dt>
          <dd className="font-mono text-xs break-all">{v}</dd>
        </div>
      ))}
    </dl>
  )
}

function ExtLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <Button variant="outline" asChild>
      <a href={href} target="_blank" rel="noreferrer">
        <Icon icon={LinkSquare02Icon} className="size-3.5" />
        {children}
      </a>
    </Button>
  )
}

const H = ({ children }: { children: ReactNode }) => <h3 className="mt-5 mb-2 text-xs font-medium text-muted-foreground">{children}</h3>

type HashState = { loading: true } | { sha256: string } | { error: string } | null

function ProcBody({ p, live, extraFlags, select, kill }: { p: Proc; live: Live; extraFlags: Conn["flags"]; select: (pid: number) => void; kill: (p: Proc) => void }) {
  const { exclude } = useExclusions()
  const [hash, setHash] = useState<HashState>(null)
  const parent = live.procs.find((x) => x.pid === p.ppid)
  const myConns = live.conns.filter((x) => x.pid === p.pid)
  const flags = [...extraFlags, ...p.flags]

  const hashIt = async (path: string) => {
    setHash({ loading: true })
    try {
      const r = await api<{ sha256?: string; error?: string }>("/api/hash?path=" + encodeURIComponent(path))
      setHash(r.sha256 ? { sha256: r.sha256 } : { error: r.error || "Hashing failed" })
    } catch {
      setHash({ error: "Sentinel is not reachable" })
    }
  }

  const rows: [string, ReactNode][] = [
    ["Path", p.path || <span className="text-muted-foreground">protected / not readable</span>],
    ["Signature", p.sig ? p.sig.status + (p.sig.signer ? " · " + p.sig.signer : "") : p.path ? "checking…" : "-"],
    ["Command", p.cmd || "-"],
    [
      "Parent",
      parent ? (
        <button type="button" className="text-left text-info hover:underline" onClick={() => select(parent.pid)}>
          {parent.name} ({parent.pid})
        </button>
      ) : (
        `${p.ppid} (exited)`
      ),
    ],
    ["Started", fmtTime(p.start)],
    ["CPU / mem", `${p.cpuPct.toFixed(1)}% · ${mb(p.mem)}`],
  ]
  if (p.title) rows.push(["Window", p.title])
  rows.push([
    "SHA-256",
    !hash ? (
      "-"
    ) : "loading" in hash ? (
      <span className="flex items-center gap-1.5 text-muted-foreground">
        <Spinner className="size-3" /> hashing…
      </span>
    ) : "sha256" in hash ? (
      <a className="text-info hover:underline" target="_blank" rel="noreferrer" href={`https://www.virustotal.com/gui/file/${hash.sha256}`}>
        {hash.sha256}
      </a>
    ) : (
      <span className="text-high">{hash.error}</span>
    ),
  ])

  return (
    <>
      <Title>
        {p.name} <span className="tnum font-mono text-xs font-normal text-muted-foreground">{p.pid}</span>
      </Title>
      {p.excluded && <ExcludedNotice excl={p.excluded} />}
      {flags.length ? (
        <FlagList flags={flags} />
      ) : p.excludedFlags?.length ? (
        <FlagList flags={p.excludedFlags} dim />
      ) : (
        <div className="my-3 flex items-center gap-2">
          <SevBadge sev="ok" label="ok" />
          <span className="text-muted-foreground">No flags</span>
        </div>
      )}
      <KV rows={rows} />
      <div className="my-3.5 flex flex-wrap gap-2">
        <ExplainButton label="Explain process" target={() => procTarget(p)} />
        {p.path && (
          <>
            <Button variant="outline" disabled={hash !== null && "loading" in hash} onClick={() => hashIt(p.path!)}>
              <Icon icon={SecurityCheckIcon} className="size-3.5" />
              Hash + VirusTotal
            </Button>
            <Button variant="outline" onClick={() => api("/api/reveal", { path: p.path })}>
              <Icon icon={FolderOpenIcon} className="size-3.5" />
              Show in folder
            </Button>
          </>
        )}
        {!p.excluded && (
          <Button
            variant="outline"
            onClick={() =>
              exclude({
                kind: "process",
                value: p.path || p.name,
                title: "Exclude process",
                hint: p.path
                  ? "Matches this executable path wherever it runs, plus every connection it owns."
                  : "No readable path, so this matches every process with this name.",
              })
            }
          >
            <Icon icon={ViewOffSlashIcon} className="size-3.5" />
            Exclude process
          </Button>
        )}
        <Button variant="destructive" onClick={() => kill(p)}>
          <Icon icon={Cancel01Icon} className="size-3.5" />
          End process
        </Button>
      </div>
      {myConns.length > 0 && (
        <>
          <H>
            Connections <span className="tnum font-mono">{myConns.length}</span>
          </H>
          <div className="flex flex-col gap-0.5 font-mono text-xs text-muted-foreground">
            {myConns.slice(0, 40).map((x) => (
              <div key={connKey(x)} className="break-all">
                {x.st === "Listen" ? `listen ${x.la}:${x.lp}` : `→ ${x.ra}:${x.rp}${x.host ? " · " + x.host : ""}`}
              </div>
            ))}
          </div>
        </>
      )}
    </>
  )
}

function ConnActions({ c }: { c: Conn }) {
  const { exclude } = useExclusions()
  const port = c.st === "Listen" ? c.lp : c.rp
  return (
    <div className="my-3.5 flex flex-wrap gap-2">
      {c.public && c.st !== "Listen" && (
        <Button variant="outline" onClick={() => exclude({ kind: "ip", value: c.ra, title: "Exclude IP", hint: "Matches this exact remote address." })}>
          <Icon icon={ViewOffSlashIcon} className="size-3.5" />
          Exclude IP
        </Button>
      )}
      {c.host && (
        <Button
          variant="outline"
          onClick={() =>
            exclude({
              kind: "host",
              value: c.host,
              title: "Exclude host",
              editable: true,
              hint: (
                <>
                  Exact reverse-DNS name, or a suffix such as <span className="font-mono text-foreground">*.{c.host.split(".").slice(-2).join(".")}</span> to cover
                  every host under it.
                </>
              ),
            })
          }
        >
          <Icon icon={ViewOffSlashIcon} className="size-3.5" />
          Exclude host
        </Button>
      )}
      <Button
        variant="outline"
        onClick={() =>
          exclude({
            kind: "port",
            value: String(port),
            title: "Exclude port",
            hint: "Matches listeners on this local port and outbound connections to this remote port.",
          })
        }
      >
        <Icon icon={ViewOffSlashIcon} className="size-3.5" />
        Exclude port {port}
      </Button>
    </div>
  )
}

function ModuleFindings({ m, detail, onFinding, go }: { m: ModuleSummary; detail: ModuleDetail; onFinding: (line: number) => void; go: (v: View) => void }) {
  const { exclude } = useExclusions()
  const fl = (detail.flags || []).filter((f) => SEVN[f.sev] >= 1).sort((a, b) => SEVN[b.sev] - SEVN[a.sev])
  return (
    <>
      <Kind>Scan module</Kind>
      <Title>{m.name}</Title>
      <p className="mt-1.5 mb-3 text-xs text-muted-foreground">{m.desc}</p>
      <div className="mb-3 flex flex-wrap items-center gap-x-3 gap-y-1">
        <SevCounts high={m.counts.high} med={m.counts.med} low={m.counts.low} />
        {!!m.excludedCount && (
          <button type="button" className="text-xs text-muted-foreground hover:text-foreground hover:underline" onClick={() => go("exclusions")}>
            {m.excludedCount} excluded
          </button>
        )}
      </div>
      <div className="border-t">
        {fl.length ? (
          fl.slice(0, 300).map((f, i) => (
            <div key={i} className="group/finding grid grid-cols-[minmax(0,1fr)_auto] items-start border-b hover:bg-muted/50">
              <button
                type="button"
                onClick={() => onFinding(f.line)}
                className="grid grid-cols-[48px_minmax(0,1fr)] items-start gap-2.5 px-1 py-2 text-left"
              >
                <SevBadge sev={f.sev} className="mt-px" />
                <span className="min-w-0">
                  <span className="block">{f.why}</span>
                  <span className="mt-0.5 block font-mono text-[11px] break-all text-muted-foreground">{f.text}</span>
                </span>
              </button>
              <div className="flex py-1.5 pr-1">
                <ExplainButton icon label="Explain finding" target={() => findingTarget(m.id, f.text)} />
                <ExcludeIconButton
                  label="Exclude finding"
                  onClick={() => exclude({ kind: "finding", value: f.text, module: m.id, title: "Exclude finding", hint: f.why })}
                />
              </div>
            </div>
          ))
        ) : (
          <p className="px-1 py-3 text-muted-foreground">No findings.</p>
        )}
      </div>
    </>
  )
}

export function Inspector({
  sel,
  live,
  modules,
  detail,
  select,
  kill,
  go,
  onFinding,
}: {
  sel: Selection
  live: Live | null
  modules: ModuleSummary[]
  detail: ModuleDetail | null
  select: (pid: number) => void
  kill: (p: Proc) => void
  go: (v: View) => void
  onFinding: (line: number) => void
}) {
  if (!sel || !live) return <p className="text-muted-foreground">Select a process, connection, or finding to inspect it.</p>

  if (sel.type === "mod") {
    const m = modules.find((x) => x.id === sel.id)
    if (!m || !detail || detail.id !== sel.id) return null
    return <ModuleFindings m={m} detail={detail} onFinding={onFinding} go={go} />
  }

  let p: Proc | undefined
  let c: Conn | undefined
  if (sel.type === "conn") {
    c = live.conns.find((x) => connKey(x) === sel.id)
    p = c && live.procs.find((x) => x.pid === c!.pid)
  } else p = live.procs.find((x) => x.pid === sel.id)

  if (!p && !c) return <p className="text-muted-foreground">That {sel.type === "proc" ? "process has exited" : "connection has closed"}.</p>

  return (
    <>
      {c ? (
        <>
          <Kind>Connection</Kind>
          <Title mono>
            {c.ra || c.la}:{c.rp || c.lp}
          </Title>
          {c.excluded && !(c.excluded.kind === "process" && p?.excluded) && <ExcludedNotice excl={c.excluded} />}
          {!p && c.flags.length > 0 && <FlagList flags={c.flags} />}
          {c.excluded && !!c.excludedFlags?.length && <FlagList flags={c.excludedFlags} dim />}
          <KV
            rows={[
              ["Host", c.host || (c.public ? "no reverse DNS" : "local network")],
              ["State", `${c.st} (${c.proto})`],
              ["Local", `${c.la}:${c.lp}`],
            ]}
          />
          <div className="my-3.5">
            <ExplainButton label="Explain connection" target={() => connTarget(c)} />
          </div>
          {c.public && (
            <div className="my-3.5 flex flex-wrap gap-2">
              <ExtLink href={`https://www.virustotal.com/gui/ip-address/${encodeURIComponent(c.ra)}`}>VirusTotal IP</ExtLink>
              <ExtLink href={`https://www.abuseipdb.com/check/${encodeURIComponent(c.ra)}`}>AbuseIPDB</ExtLink>
            </div>
          )}
          {!c.excluded && <ConnActions c={c} />}
          <Separator className="my-4" />
          <H>Owning process</H>
          {!p && <p className="text-muted-foreground">The owning process ({c.pid}) is not in the process list.</p>}
        </>
      ) : (
        <Kind>Process</Kind>
      )}
      {p && <ProcBody key={p.pid} p={p} live={live} extraFlags={c?.flags ?? []} select={select} kill={kill} />}
    </>
  )
}
