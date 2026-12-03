/** Home network inventory: devices on this PC's LAN/Wi-Fi, friendly names, and heuristic camera/microphone flags. */
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Spinner } from "@/components/ui/spinner"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { excludedRowClass, headerClass, PageTitle, PlainHead } from "@/components/common"
import { ServerApprovalButton } from "@/features/history/ServerApproval"
import { ErrorNotice, Loading, Muted, Pager, Tag, Unavailable } from "@/features/shared/kit"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { getLanVendorsPending, listLanDevices, listLanScans, startLanScan, updateLanDevice } from "@/lib/v1/api"
import { lanVendorLookup, requestLanVendorApproval } from "@/lib/v1/approvals"
import { followJob } from "@/lib/v1/jobs"
import type { LanDevice } from "@/lib/v1/types"

const PAGE = 200
const CAPTURE: Record<LanDevice["classification"]["capture"], { label: string; tone?: "high" | "med" }> = {
  camera: { label: "camera", tone: "high" },
  camera_or_microphone: { label: "camera or mic", tone: "med" },
  microphone: { label: "microphone", tone: "med" },
  unknown: { label: "unknown" },
  none: { label: "none" },
}
const VENDOR_STATUS: Record<LanDevice["vendor_status"], string> = {
  found: "",
  not_found: "Unknown vendor",
  not_looked_up: "Not looked up",
  randomized: "Private MAC",
}

function NameCell({ d, onSaved }: { d: LanDevice; onSaved: () => void }) {
  const [value, setValue] = useState(d.name ?? "")
  const act = useAction()
  const save = () => {
    const name = value.trim()
    if (name === (d.name ?? "")) return
    void act.run(async () => {
      await updateLanDevice(d.id, { name: name || null })
      onSaved()
    })
  }
  return (
    <div className="grid gap-0.5">
      <div className="flex items-center gap-1">
        <Input
          aria-label={`Name for ${d.ip}`}
          value={value}
          maxLength={64}
          placeholder={d.hostname ?? "Unnamed"}
          disabled={act.busy}
          onChange={(e) => setValue(e.target.value)}
          onBlur={save}
          onKeyDown={(e) => e.key === "Enter" && save()}
          className="h-7 w-48 text-xs"
        />
        {d.new && <Tag tone="info">new</Tag>}
        {d.is_gateway && <Tag>router</Tag>}
        {d.is_self && <Tag tone="ok">this PC</Tag>}
      </div>
      {d.hostname && d.name && <span className="font-mono text-[10px] break-all text-muted-foreground">{d.hostname}</span>}
      {act.error && <ErrorNotice error={act.error} />}
    </div>
  )
}

function DeviceRow({ d, onSaved }: { d: LanDevice; onSaved: () => void }) {
  const cap = CAPTURE[d.classification.capture]
  return (
    <TableRow className={`align-top text-xs [&>td]:px-2 [&>td]:py-1 ${d.online ? "" : excludedRowClass}`}>
      <TableCell>
        <span
          role="img"
          aria-label={d.online ? "Online" : "Offline"}
          title={d.online ? "Seen by the latest scan" : "Not seen by the latest scan"}
          className={`inline-block size-2 rounded-full border align-middle ${d.online ? "border-ok bg-ok" : "border-border"}`}
        />
      </TableCell>
      <TableCell>
        <NameCell key={`${d.id}:${d.name ?? ""}`} d={d} onSaved={onSaved} />
      </TableCell>
      <TableCell className="tnum font-mono whitespace-nowrap">{d.ip}</TableCell>
      <TableCell className="font-mono whitespace-nowrap">
        {d.mac} {d.randomized && <Tag>random</Tag>}
      </TableCell>
      <TableCell className="max-w-56 break-words whitespace-normal">{d.vendor ?? <span className="text-muted-foreground">{VENDOR_STATUS[d.vendor_status]}</span>}</TableCell>
      <TableCell className="tnum font-mono">{d.open_ports.length ? d.open_ports.join(", ") : <span className="text-muted-foreground">none</span>}</TableCell>
      <TableCell className="w-72 max-w-72 whitespace-normal">
        <span title={d.classification.reasons.join("\n")}>
          <Tag tone={cap.tone}>{cap.label}</Tag>
        </span>
        {d.classification.reasons.length > 0 && <div className="mt-0.5 text-[10px] break-words text-muted-foreground">{d.classification.reasons[0]}</div>}
      </TableCell>
      <TableCell className="whitespace-nowrap">{fmtTime(d.last_seen)}</TableCell>
    </TableRow>
  )
}

export default function LanView() {
  const [offset, setOffset] = useState(0)
  const devices = useV1Query(`lan-devices:${offset}`, (signal) => listLanDevices({ limit: PAGE, offset }, { signal }))
  const scans = useV1Query("lan-scans", (signal) => listLanScans({ limit: 1 }, { signal }))
  const pending = useV1Query("lan-pending", (signal) => getLanVendorsPending({ signal }))
  const scan = useAction()
  const [stage, setStage] = useState<string | null>(null)
  const [scanNote, setScanNote] = useState<string | null>(null)
  const reload = () => {
    devices.reload()
    scans.reload()
    pending.reload()
  }

  const runScan = () =>
    scan.run(async () => {
      setScanNote(null)
      try {
        const r = await startLanScan()
        const { view } = await followJob(r.job, { onUpdate: (v) => setStage(v.stage) })
        if (view.state !== "completed") setScanNote(`Scan ${view.state}${view.error ? `: ${view.error.message}` : ""}`)
      } finally {
        setStage(null)
        reload()
      }
    })

  const head = (
    <PageTitle title="Home network">Devices on this PC's Wi-Fi/LAN. Camera and microphone flags are guesses from vendor and open ports, not proof.</PageTitle>
  )
  if (devices.error?.status === 404)
    return (
      <div className="h-full overflow-auto px-6 pt-5 pb-10">
        {head}
        <Unavailable title="Home network inventory is not available" reason="The lan package is not installed in this Sentinel build." />
      </div>
    )

  const last = scans.data?.items[0]
  const ouis = pending.data?.ouis ?? []
  const outbound = pending.data?.outbound_enabled ?? false
  return (
    <div className="h-full overflow-auto px-6 pt-5 pb-10">
      {head}
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <Button size="sm" disabled={scan.busy} onClick={() => void runScan()}>
          {scan.busy && <Spinner className="size-3.5" />}
          {scan.busy ? `Scanning${stage ? ` (${stage})` : ""}…` : "Scan now"}
        </Button>
        <ServerApprovalButton
          label={`Look up vendors (${ouis.length})`}
          disabled={!ouis.length || !outbound}
          request={() => requestLanVendorApproval()}
          title="Look up device vendors online?"
          description="Sentinel asks api.macvendors.com which manufacturer owns each MAC prefix. One request per prefix."
          acknowledge="I understand these prefixes are sent to api.macvendors.com."
          confirmLabel="Approve and look up"
          preview={(req) => {
            const list = Array.isArray(req.params.ouis) ? (req.params.ouis as unknown[]).map(String) : []
            return (
              <p className="text-xs">
                Sends only these {list.length} manufacturer prefixes (first three bytes of a MAC address): <span className="font-mono">{list.join(", ")}</span>. Full
                MAC addresses, IPs, hostnames and names are never sent; private (randomized) MACs are skipped.
              </p>
            )
          }}
          perform={async (req, approval, c) => {
            const r = await lanVendorLookup({ request: req, approval, confirmation: c })
            await followJob(r.job)
            reload()
          }}
        />
        {last && (
          <Muted>
            Last scan {fmtTime(last.finished_at ?? last.created_at)}: {last.status}
            {last.subnet && ` · ${last.subnet}`}
            {last.status === "completed" && ` · ${last.device_count} devices, ${last.new_count} new`}
            {last.error && ` · ${last.error}`}
          </Muted>
        )}
      </div>
      {pending.data && !outbound && <Muted className="mb-2 block">Enable internet access in Settings to look up vendors</Muted>}
      {scanNote && (
        <p role="status" className="mb-2 text-xs text-high">
          {scanNote}
        </p>
      )}
      {scan.error && <ErrorNotice error={scan.error} />}
      {devices.error && <ErrorNotice error={devices.error} onRetry={devices.reload} />}
      {devices.loading && !devices.data && <Loading />}
      {devices.data && devices.data.items.length === 0 && <Muted>No devices yet. Run a scan to list what is on your network.</Muted>}
      {devices.data && devices.data.items.length > 0 && (
        <>
          <Table>
            <TableHeader className={headerClass}>
              <TableRow>
                <PlainHead>
                  <span className="sr-only">Online</span>
                </PlainHead>
                <PlainHead>Name</PlainHead>
                <PlainHead>IP</PlainHead>
                <PlainHead>MAC</PlainHead>
                <PlainHead>Vendor</PlainHead>
                <PlainHead>Open ports</PlainHead>
                <PlainHead>Camera/Mic</PlainHead>
                <PlainHead>Last seen</PlainHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {devices.data.items.map((d) => (
                <DeviceRow key={d.id} d={d} onSaved={devices.reload} />
              ))}
            </TableBody>
          </Table>
          <Pager offset={offset} limit={PAGE} total={devices.data.page.total} count={devices.data.items.length} onOffset={setOffset} label="devices" />
        </>
      )}
    </div>
  )
}
