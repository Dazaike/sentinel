import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, PageTitle, PlainHead } from "@/components/common"
import { LevelDot } from "@/components/sev"
import { capLabel, fmtTime } from "@/lib/format"
import type { Live } from "@/lib/types"

export function CaptureView({ live }: { live: Live }) {
  const rows = live.consent
  return (
    <div className="h-full overflow-auto px-6 pt-5 pb-10">
      <PageTitle title="Capture watch">
        Windows records every app that uses the camera, microphone, or the Windows screen-capture API. An entry with no stop time is capturing right now.
        Apps that grab the screen through older GDI or DXGI calls (most screenshot tools, OBS, many RATs) do not appear here; use the process and memory
        scans for those.
      </PageTitle>
      <Table className="table-fixed" containerClassName="overflow-visible">
        <TableHeader className={headerClass}>
          <TableRow className="hover:bg-transparent">
            <PlainHead className="w-8" />
            <PlainHead className="w-44">Capability</PlainHead>
            <PlainHead>App</PlainHead>
            <PlainHead className="w-48">Last started</PlainHead>
            <PlainHead className="w-48">Last stopped</PlainHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((c) => (
            <TableRow key={c.cap + "|" + c.app} className="[&>td]:px-2 [&>td]:py-1.5">
              <TableCell>
                <LevelDot level={c.inUse ? 3 : -1} />
              </TableCell>
              <TableCell>{capLabel(c.cap)}</TableCell>
              <TableCell className="truncate font-mono" title={c.app}>
                {c.app}
              </TableCell>
              <TableCell className="text-muted-foreground">{fmtTime(c.start)}</TableCell>
              <TableCell className={c.inUse ? "" : "text-muted-foreground"}>{c.inUse ? <span className="text-high">In use now</span> : fmtTime(c.stop)}</TableCell>
            </TableRow>
          ))}
          {!rows.length && (
            <TableRow>
              <TableCell colSpan={5} className="py-4 text-muted-foreground">
                No usage recorded.
              </TableCell>
            </TableRow>
          )}
        </TableBody>
      </Table>
    </div>
  )
}
