/** Settings → Deep analysis: Ghidra install path, pin status and the re-check job (docs/api/deep.md §1.1, §4). */
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { SectionTitle } from "@/components/common"
import { JobProgress } from "@/features/analysis/JobProgress"
import { CopyValue, ErrorNotice, Limitations, Loading, Muted, Tag, Unavailable } from "@/features/shared/kit"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { fmtTime } from "@/lib/format"
import { configureDeepTool, listDeepTools, testDeepTool } from "@/lib/v1/api"
import type { DeepTool, Job } from "@/lib/v1/types"

const STATUS_TEXT: Record<DeepTool["status"], string> = {
  unconfigured: "not configured",
  ok: "ready",
  changed: "a pinned file changed since it was configured; set the path again",
  missing: "the installation is missing",
}

/** The server re-parses the path on a batch command line; it only accepts these characters after the drive. */
const PATH_RE = /^[A-Za-z]:\\[A-Za-z0-9 _.\-\\]*$/

function GhidraRow({ t, onSaved }: { t: DeepTool; onSaved: () => void }) {
  const [path, setPath] = useState(t.path ?? "")
  const [editing, setEditing] = useState(false)
  const [job, setJob] = useState<Job | null>(null)
  const act = useAction()
  const warn = path.trim() && !PATH_RE.test(path.trim()) ? "Use an absolute path with only letters, digits, spaces and _ . - \\ after the drive." : null
  return (
    <li className="grid gap-1.5 px-3 py-2">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="font-medium">{t.name}</span>
        <Tag tone={t.available ? "ok" : t.status === "changed" || t.status === "missing" ? "high" : undefined}>{STATUS_TEXT[t.status]}</Tag>
        {t.version && (
          <span className="font-mono text-muted-foreground">
            {t.version}
            {t.release && ` ${t.release}`}
          </span>
        )}
        <span className="flex-1" />
        <Button variant="outline" size="sm" onClick={() => setEditing((v) => !v)}>
          {t.configured ? "Change path" : "Set path"}
        </Button>
        {t.configured && (
          <Button
            variant="outline"
            size="sm"
            disabled={act.busy}
            onClick={() =>
              act.run(async () => {
                await configureDeepTool(t.id, null)
                onSaved()
              })
            }
          >
            Remove
          </Button>
        )}
        <Button variant="outline" size="sm" disabled={act.busy || !t.configured} onClick={() => act.run(async () => setJob((await testDeepTool(t.id)).job))}>
          Re-check
        </Button>
      </div>
      {t.description && <p className="text-[11px] text-muted-foreground">{t.description}</p>}
      {t.path && (
        <p className="text-[11px] text-muted-foreground">
          <CopyValue value={t.path} />
          {t.pin_digest && <span className="font-mono"> · pins {t.pin_digest.slice(0, 12)}…</span>}
          {t.checked_at && ` · checked ${fmtTime(t.checked_at)}`}
        </p>
      )}
      {t.headless_path && <p className="font-mono text-[11px] break-all text-muted-foreground">launcher {t.headless_path}</p>}
      {t.reason && <p className="text-[11px] text-muted-foreground">{t.reason}</p>}
      <Limitations items={t.limitations} className="text-[10px]" />
      {editing && (
        <form
          className="grid gap-2"
          onSubmit={(e) => {
            e.preventDefault()
            void act.run(async () => {
              await configureDeepTool(t.id, path.trim())
              setEditing(false)
              onSaved()
            })
          }}
        >
          <p className="text-[11px] text-muted-foreground">
            The Ghidra installation folder (or its support\analyzeHeadless.bat). Sentinel pins the launcher and version files by hash and refuses to run Ghidra if they change.
            Re-check only re-hashes them and reads the version file; nothing is executed.
          </p>
          <Input aria-label="Ghidra installation path" value={path} onChange={(e) => setPath(e.target.value)} placeholder={"C:\\Tools\\ghidra_11.1.2_PUBLIC"} className="w-full max-w-xl font-mono" spellCheck={false} />
          {warn && <p className="text-xs text-med">{warn}</p>}
          <div>
            <Button type="submit" variant="outline" size="sm" disabled={!path.trim() || act.busy}>
              Save
            </Button>
          </div>
        </form>
      )}
      {act.error && <ErrorNotice error={act.error} />}
      {job && <JobProgress key={job.id} job={job} title="Re-check Ghidra" compact onDone={onSaved} onError={onSaved} />}
    </li>
  )
}

export function GhidraSection() {
  const q = useV1Query("deep-tools", (signal) => listDeepTools({ signal }))
  return (
    <section aria-labelledby="set-deep">
      <SectionTitle>
        <span id="set-deep">Deep analysis (Ghidra)</span>
      </SectionTitle>
      <p className="mb-2 max-w-3xl text-xs text-muted-foreground">
        Optional headless Ghidra for decompiling registered PE files. It runs on a verified private copy with fixed arguments and resource limits; the analyzed file is never
        executed.
      </p>
      {q.error &&
        (q.error.status === 404 ? (
          <Unavailable title="Deep analysis is not available" reason="The deep analysis package is not installed in this Sentinel build." />
        ) : (
          <ErrorNotice error={q.error} onRetry={q.reload} />
        ))}
      {q.loading && !q.data && <Loading />}
      {q.data && (
        <ul className="rounded-lg border">
          {q.data.items.map((t) => (
            <GhidraRow key={`${t.id}:${t.path ?? ""}`} t={t} onSaved={q.reload} />
          ))}
          {!q.data.items.length && <Muted className="px-3">No deep analysis tools are known to this build.</Muted>}
        </ul>
      )}
    </section>
  )
}
