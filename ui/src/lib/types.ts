export type Sev = "high" | "med" | "low" | "info"
export type FlagTuple = [Sev, string]

export interface Sig {
  status: string
  signer: string
}

export interface Proc {
  pid: number
  ppid: number
  name: string
  path: string | null
  cmd: string | null
  start: string | null
  cpu: number
  mem: number
  title: string | null
  cpuPct: number
  sig: Sig | null
  ext: number
  flags: FlagTuple[]
  level: number
  excluded?: ExclusionRef
  excludedFlags?: FlagTuple[]
}

export interface Conn {
  pid: number
  proto: string
  la: string
  lp: number
  ra: string
  rp: number
  st: string
  name: string
  host: string
  public: boolean
  flags: FlagTuple[]
  level: number
  excluded?: ExclusionRef
  excludedFlags?: FlagTuple[]
}

export interface Consent {
  cap: string
  app: string
  start: string | null
  stop: string | null
  inUse: boolean
}

export interface Defender {
  present?: boolean
  rtp?: boolean
}

export interface Live {
  procs: Proc[]
  conns: Conn[]
  consent: Consent[]
  ts: number
  error: string | null
  defender: Defender
  elevated: boolean
  sigPending: number
}

export interface ModFlag {
  line: number
  sev: Sev
  why: string
  section: string
  text: string
}

export type ModStatus = "idle" | "running" | "done" | "error"

export interface ModuleSummary {
  id: string
  name: string
  desc: string
  admin: boolean | null
  confirm: string | null
  status: ModStatus
  started: string | null
  finished: string | null
  error: string | null
  counts: Record<Sev, number>
  ranElevated: boolean | null
  top: ModFlag[]
  excludedCount?: number
}

export interface ModuleTable {
  columns: string[]
  rows: { cells: string[]; flags: FlagTuple[]; level: number; key: string; excluded?: ExclusionRef; excludedFlags?: FlagTuple[] }[]
}

export interface ModuleDetail extends ModuleSummary {
  text?: string
  flags?: ModFlag[]
  table?: ModuleTable | null
}

export type View = "overview" | "processes" | "network" | "capture" | "scans" | "lan" | "exclusions" | "investigations" | "sandbox" | "baselines" | "health" | "audit" | "settings"

export type ExclusionKind = "process" | "ip" | "host" | "port" | "finding"

export interface ExclusionRef {
  id: string
  kind: ExclusionKind
  value: string
}

export interface Exclusion extends ExclusionRef {
  module: string | null
  note: string
  created: string
}

export type Selection =
  | { type: "proc"; id: number }
  | { type: "conn"; id: string }
  | { type: "mod"; id: string }
  | null

export type SortState = [key: string, dir: 1 | -1]
