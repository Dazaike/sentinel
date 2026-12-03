import { lazy, Suspense, useCallback, useEffect, useRef, useState } from "react"
import { Header, Nav } from "@/components/Chrome"
import { useDialogs } from "@/components/confirm"
import { ExclusionsProvider } from "@/components/exclusions"
import { Inspector } from "@/components/Inspector"
import { api } from "@/lib/api"
import { nextSort } from "@/lib/format"
import type { Exclusion, Live, ModuleDetail, ModuleSummary, Proc, Selection, SortState, View } from "@/lib/types"
import { CaptureView } from "@/views/Capture"
import { ExclusionsView } from "@/views/Exclusions"
import { NetworkView } from "@/views/Network"
import { needsReview, OverviewView } from "@/views/Overview"
import { ProcessesView } from "@/views/Processes"
import { ScansView, type FocusLine } from "@/views/Scans"
import { ExplainProvider } from "@/features/investigations/explain"
import { NavContext, type AppNav, type NewInvestigationMode } from "@/features/shared/nav"

// Investigation and advanced screens are loaded on first use so the monitoring views stay a small main chunk.
const InvestigationsView = lazy(() => import("@/features/investigations/InvestigationsView").then((m) => ({ default: m.InvestigationsView })))
const SettingsView = lazy(() => import("@/features/settings/SettingsView").then((m) => ({ default: m.SettingsView })))
const AuditView = lazy(() => import("@/features/audit/AuditView").then((m) => ({ default: m.AuditView })))
const SandboxView = lazy(() => import("@/features/sandbox/SandboxView"))
const BaselinesView = lazy(() => import("@/features/history/BaselinesView"))
const HealthView = lazy(() => import("@/features/history/HealthView"))
const LanView = lazy(() => import("@/features/lan/LanView"))
const NewInvestigationDialog = lazy(() => import("@/features/investigations/NewInvestigation").then((m) => ({ default: m.NewInvestigationDialog })))
const WIDE: Partial<Record<View, true>> = { investigations: true, settings: true, audit: true, sandbox: true, baselines: true, health: true, lan: true }

// Dev-only, opt-in (`?fixtures` on the Vite dev server): answers not-yet-merged feature endpoints with
// synthetic data. `import.meta.env.DEV` is statically false in production builds, so this branch and the
// fixture modules are dropped from the bundle.
const FIXTURES = import.meta.env.DEV && new URLSearchParams(location.search).has("fixtures")
if (FIXTURES) (await import("@/features/dev/__fixtures__/transport")).installFixtureTransport()

export default function App() {
  const { confirm, notify } = useDialogs()
  const [live, setLive] = useState<Live | null>(null)
  const [modules, setModules] = useState<ModuleSummary[]>([])
  const [exclusions, setExclusions] = useState<Exclusion[]>([])
  const [connected, setConnected] = useState(true)
  const [stopped, setStopped] = useState(false)
  const [view, setView] = useState<View>("overview")
  const [sel, setSel] = useState<Selection>(null)
  const [q, setQ] = useState("")
  const [flaggedOnly, setFlaggedOnly] = useState(false)
  const [sort, setSort] = useState<{ procs: SortState; conns: SortState }>({ procs: ["level", -1], conns: ["level", -1] })
  const [modSel, setModSel] = useState<string | null>(null)
  const [modDetail, setModDetail] = useState<ModuleDetail | null>(null)
  const [modFlagsOnly, setModFlagsOnly] = useState(false)
  const [focus, setFocus] = useState<FocusLine | null>(null)
  const [invSel, setInvSel] = useState<string | null>(null)
  const [sandboxArtifact, setSandboxArtifact] = useState<string | null>(null)
  const [newInv, setNewInv] = useState<{ mode?: NewInvestigationMode; query?: string; path?: string } | null>(null)

  // The poller reads these outside React's render cycle.
  const modSelRef = useRef<string | null>(null)
  const detailRef = useRef<ModuleDetail | null>(null)
  const busy = useRef(false)
  const again = useRef(false)
  // Exclusion changes regrade a finished module without changing its status, so force a detail refetch.
  const staleDetail = useRef(false)

  const setDetail = (d: ModuleDetail | null) => {
    detailRef.current = d
    setModDetail(d)
  }

  const tick = useCallback(async () => {
    if (busy.current) {
      again.current = true
      return
    }
    busy.current = true
    try {
      do {
        again.current = false
        try {
          const [l, m, x] = await Promise.all([api<Live>("/api/live"), api<ModuleSummary[]>("/api/modules"), api<Exclusion[]>("/api/exclusions")])
          if (!Array.isArray(l.procs) || !Array.isArray(m)) throw new Error("bad response")
          setLive(l)
          setModules(m)
          if (Array.isArray(x)) setExclusions(x)
          setConnected(true)
          const id = modSelRef.current
          const s = id ? m.find((x) => x.id === id) : undefined
          const d = detailRef.current
          const stale = staleDetail.current
          staleDetail.current = false
          if (id && s && (stale || s.status === "running" || !d || d.id !== id || d.finished !== s.finished || d.status !== s.status)) {
            const nd = await api<ModuleDetail>("/api/module/" + id)
            if (modSelRef.current === id) setDetail(nd)
          }
        } catch {
          setConnected(false)
        }
      } while (again.current)
    } finally {
      busy.current = false
    }
  }, [])

  useEffect(() => {
    if (stopped) return
    tick()
    const t = setInterval(tick, 3000)
    return () => clearInterval(t)
  }, [tick, stopped])

  const refresh = useCallback(() => {
    staleDetail.current = true
    tick()
  }, [tick])

  const go = (v: View) => setView(v)

  const select = (type: "proc" | "conn", id: number | string, toView?: View) => {
    setSel(type === "proc" ? { type, id: id as number } : { type, id: id as string })
    if (toView) setView(toView)
  }

  const openModule = async (id: string, line?: number) => {
    modSelRef.current = id
    setModSel(id)
    setView("scans")
    setSel({ type: "mod", id })
    setFocus(null)
    if (detailRef.current?.id !== id) setDetail(null)
    try {
      const d = await api<ModuleDetail>("/api/module/" + id)
      if (modSelRef.current !== id) return
      setDetail(d)
      if (line != null) setFocus({ line, n: Date.now() })
    } catch {
      setConnected(false)
    }
  }

  const run = async (id: string) => {
    const m = modules.find((x) => x.id === id)
    if (!m || !live) return
    if (m.confirm && !(await confirm({ title: `Run ${m.name}?`, description: m.confirm, action: "Run" }))) return
    if (
      m.admin &&
      !live.elevated &&
      !(await confirm({
        title: "Run without administrator rights?",
        description: `${m.name} needs administrator rights to see everything. Run anyway with limited visibility?`,
        action: "Run anyway",
      }))
    )
      return
    await api("/api/run/" + id, {})
    modSelRef.current = id
    setModSel(id)
    setSel((s) => (s?.type === "mod" ? { type: "mod", id } : s))
    tick()
  }

  const runAll = async () => {
    if (!live) return
    for (const m of modules)
      if (!m.confirm && m.status !== "running" && !m.id.startsWith("msert_full") && (live.elevated || !m.admin)) await api("/api/run/" + m.id, {})
    tick()
  }

  const kill = async (p: Proc) => {
    const ok = await confirm({
      title: `End ${p.name} (${p.pid})?`,
      description: "Unsaved work in it will be lost.",
      action: "End process",
      destructive: true,
    })
    if (!ok) return
    const r = await api<{ ok: boolean; msg: string }>("/api/kill", { pid: p.pid })
    if (!r.ok) await notify({ title: `Could not end ${p.name}`, description: r.msg || "taskkill failed." })
    tick()
  }

  const elevate = async () => {
    const r = await api<{ ok: boolean; msg?: string }>("/api/elevate", {})
    if (!r.ok) {
      await notify({ title: "Not restarted", description: r.msg || "Elevation failed." })
      return
    }
    setConnected(false)
  }

  const shutdown = async () => {
    const running = modules.filter((m) => m.status === "running").map((m) => m.name)
    const ok = await confirm({
      title: "Shut down Sentinel?",
      description: running.length
        ? `Stops ${running.join(", ")} and every helper process, then closes the server. Interrupted scans are saved as stopped; finished results are kept.`
        : "Stops every helper process and closes the server. Finished scan results are kept.",
      action: "Shut down",
      destructive: true,
    })
    if (!ok) return
    try {
      await api("/api/shutdown", {})
    } catch {
      // The server exits right after answering; a dropped connection still means it is going down.
    }
    setStopped(true)
    setConnected(false)
  }

  const onSort = (key: "procs" | "conns") => (col: string) => setSort((s) => ({ ...s, [key]: nextSort(s[key], col) }))

  const selKey = sel ? `${sel.type}:${sel.id}` : "none"

  const nav: AppNav = {
    go,
    openInvestigation: (id) => {
      setInvSel(id)
      setView("investigations")
    },
    openSandbox: (artifactId) => {
      setSandboxArtifact(artifactId ?? null)
      setView("sandbox")
    },
    openScan: (id, line) => void openModule(id, line),
    newInvestigation: (initial) => setNewInv(initial ?? {}),
  }

  let body
  if (stopped)
    body = (
      <p className="px-6 py-5 text-muted-foreground">
        Sentinel is shut down and its scan processes are stopped. Run <span className="font-mono text-foreground">Sentinel.cmd</span> as administrator to start it again.
      </p>
    )
  else if (view === "investigations") body = <InvestigationsView selected={invSel} onSelect={setInvSel} />
  else if (view === "settings") body = <SettingsView />
  else if (view === "audit") body = <AuditView />
  else if (view === "sandbox") body = <SandboxView initialArtifactId={sandboxArtifact} />
  else if (view === "baselines") body = <BaselinesView />
  else if (view === "health") body = <HealthView />
  else if (view === "lan") body = <LanView />
  else if (!live) body = <p className="px-6 py-5 text-muted-foreground">{connected ? "Collecting first snapshot…" : "Sentinel server is not reachable."}</p>
  else if (view === "overview")
    body = (
      <OverviewView
        live={live}
        modules={modules}
        items={needsReview(live, modules, select, openModule)}
        go={go}
        elevate={elevate}
        runAll={runAll}
        scanning={modules.some((m) => m.status === "running")}
      />
    )
  else if (view === "processes")
    body = (
      <ProcessesView
        live={live}
        sel={sel}
        select={(pid) => select("proc", pid)}
        q={q}
        setQ={setQ}
        flaggedOnly={flaggedOnly}
        setFlaggedOnly={setFlaggedOnly}
        sort={sort.procs}
        onSort={onSort("procs")}
      />
    )
  else if (view === "network")
    body = (
      <NetworkView
        live={live}
        sel={sel}
        select={(k) => select("conn", k)}
        q={q}
        setQ={setQ}
        flaggedOnly={flaggedOnly}
        setFlaggedOnly={setFlaggedOnly}
        sort={sort.conns}
        onSort={onSort("conns")}
      />
    )
  else if (view === "capture") body = <CaptureView live={live} />
  else if (view === "exclusions") body = <ExclusionsView exclusions={exclusions} modules={modules} />
  else
    body = (
      <ScansView
        modules={modules}
        modSel={modSel}
        detail={modDetail}
        openModule={(id) => openModule(id)}
        run={run}
        flaggedOnly={modFlagsOnly}
        setFlaggedOnly={setModFlagsOnly}
        focus={focus}
      />
    )

  // Investigation, audit, settings and advanced screens use the full width; the live Inspector belongs to the monitoring views.
  const wide = WIDE[view] === true

  return (
    <ExclusionsProvider onChanged={refresh}>
    <NavContext.Provider value={nav}>
      <ExplainProvider
        onOpen={(id) => {
          setInvSel(id)
          setView("investigations")
        }}
      >
        <div className={FIXTURES ? "grid h-full grid-rows-[auto_48px_minmax(0,1fr)]" : "grid h-full grid-rows-[48px_minmax(0,1fr)]"}>
          {FIXTURES && (
            <div role="status" className="bg-med/15 px-4 py-1 text-xs text-med">
              Dev fixture mode: AI, intelligence, static, rule, deep analysis, sandbox and history data is synthetic test data, not from this PC.
            </div>
          )}
          <Header
            live={live}
            modules={modules}
            connected={connected}
            stopped={stopped}
            running={modules.some((m) => m.status === "running")}
            elevate={elevate}
            runAll={runAll}
            shutdown={shutdown}
            newInvestigation={() => setNewInv({})}
            openOverview={() => setView("overview")}
          />
          <div
            className={
              wide
                ? "grid min-h-0 grid-cols-[196px_minmax(0,1fr)] 2xl:grid-cols-[208px_minmax(0,1fr)]"
                : "grid min-h-0 grid-cols-[196px_minmax(0,1fr)_340px] 2xl:grid-cols-[208px_minmax(0,1fr)_400px]"
            }
          >
            <Nav view={view} go={go} live={live} modules={modules} exclusions={exclusions.length} />
            <main className="min-h-0 min-w-0">
              <Suspense fallback={<p className="px-6 py-5 text-muted-foreground">Loading…</p>}>
                <div key={stopped ? "stopped" : view} className="h-full animate-in fade-in slide-in-from-bottom-1 duration-200 motion-reduce:animate-none">
                  {body}
                </div>
              </Suspense>
            </main>
            {!wide && (
              <aside aria-label="Inspector" className="min-h-0 min-w-0 overflow-auto border-l bg-panel p-4">
                <Inspector
                  key={selKey}
                  sel={sel}
                  live={live}
                  modules={modules}
                  detail={modDetail}
                  select={(pid) => select("proc", pid)}
                  kill={kill}
                  go={go}
                  onFinding={(line) => {
                    if (view !== "scans") setView("scans")
                    setFocus({ line, n: Date.now() })
                  }}
                />
              </aside>
            )}
          </div>
        </div>
        {newInv && (
          <Suspense fallback={null}>
            <NewInvestigationDialog open onOpenChange={(o) => !o && setNewInv(null)} initial={newInv} onCreated={nav.openInvestigation} />
          </Suspense>
        )}
      </ExplainProvider>
    </NavContext.Provider>
    </ExclusionsProvider>
  )
}
