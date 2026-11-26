import { useState } from "react"
import { FileSearchIcon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Spinner } from "@/components/ui/spinner"
import { Icon, ToggleLabel } from "@/components/common"
import { IntelPreviewView } from "@/features/research/ResearchTab"
import { ErrorNotice, Muted } from "@/features/shared/kit"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { getSettings, listIntelProviders, startResearch, type ResearchRequest } from "@/lib/v1/api"
import { intelApprovalDraft, issueApproval, type UserConfirmation } from "@/lib/v1/approvals"
import { V1Error } from "@/lib/v1/errors"
import { intelApprovalNeeded, type IntelApprovalNeeded, type Job } from "@/lib/v1/types"
import { parse } from "@/lib/v1/validate"
import { ApprovalDialog } from "./ApprovalDialog"
import { JobProgress, type JobOutcome } from "./JobProgress"

const PROVIDER_ID = "general_search"

/** Search text suggested from the investigation label: no PID suffix, and nothing that looks like a path. */
export function suggestQuery(label: string | undefined): string {
  const v = (label ?? "").replace(/\s*\(PID \d+\)\s*$/, "").trim()
  return /[\\/]|^[A-Za-z]:/.test(v) ? "" : v.slice(0, 200)
}

/**
 * Optional web search before an Ask question. The search is its own approved step (the server binds every AI approval
 * to the exact evidence it sends, so results must exist as evidence before the answer is estimated). Only the typed
 * query text leaves this PC, to the "Web search (Gemini)" provider, after the user approves the exact request.
 */
export function WebSearchStep({
  investigationId,
  defaultQuery,
  on,
  onToggle,
  searched,
  onSearched,
}: {
  investigationId: string
  defaultQuery: string
  on: boolean
  onToggle: (v: boolean) => void
  searched: boolean
  onSearched: () => void
}) {
  const providers = useV1Query("intel-providers", (signal) => listIntelProviders({ signal }))
  const settings = useV1Query("settings", (signal) => getSettings({ signal }))
  const [query, setQuery] = useState(defaultQuery)
  const [need, setNeed] = useState<{ need: IntelApprovalNeeded; body: ResearchRequest } | null>(null)
  const [job, setJob] = useState<Job | null>(null)
  const [running, setRunning] = useState(false)
  const [note, setNote] = useState<string | null>(null)
  const review = useAction()

  const provider = providers.data?.items.find((p) => p.id === PROVIDER_ID)
  const outbound = settings.data?.items.find((i) => i.key === "network.outbound_enabled")?.value === true
  if (!provider) return null // intelligence package absent or still loading: Ask works exactly as before
  const usable = provider.enabled && provider.configured && provider.available && outbound
  const why = !outbound ? "Turn on “Allow internet requests” in Settings." : !provider.configured || !provider.enabled ? "Enable “Web search (Gemini)” and add its API key in Settings → Intelligence providers." : null
  const value = query.trim().split(/\s+/).join(" ")

  const begin = (r: { job: Job }) => {
    setRunning(true)
    setNote(null)
    setJob(r.job)
  }
  const start = () =>
    review.run(async () => {
      const body: ResearchRequest = { investigation_id: investigationId, indicators: [{ type: "text", value }], providers: [PROVIDER_ID], force_refresh: false }
      try {
        begin(await startResearch(body)) // no approval: the server answers approval_required with the exact preview
      } catch (e) {
        if (!(e instanceof V1Error) || e.code !== "approval_required") throw e
        setNeed({ need: parse(intelApprovalNeeded, e.details ?? {}, "$.error.details"), body })
      }
    })
  const confirm = async (c: UserConfirmation) => {
    if (!need) throw new V1Error("approval_boundary", "Review the search again.")
    const approval = await issueApproval(intelApprovalDraft(need.need), c)
    begin(await startResearch({ ...need.body, approval_id: approval.id }))
  }
  const done = (o: JobOutcome) => {
    setRunning(false)
    if (o.job.state === "completed") onSearched()
    else setNote("The search did not return an answer (see the Research tab for the provider's error). The question is not sent until a search succeeds or web search is switched off.")
  }

  return (
    <div className="grid gap-2 rounded-md border px-3 py-2">
      <div className="flex flex-wrap items-center gap-3">
        <ToggleLabel checked={on && usable} onChange={(v) => usable && onToggle(v)}>
          Search the web before asking
        </ToggleLabel>
        {!usable && <span className="text-[11px] text-muted-foreground">{why}</span>}
      </div>
      {on && usable && (
        <>
          <p className="text-[11px] text-muted-foreground">
            Sends only the text below (never paths or evidence) to Google Gemini with web search, after you approve the exact request. The answer is a model summary of web pages and is added to this investigation as evidence the AI can cite.
          </p>
          <form
            className="flex flex-wrap items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              if (value && !running && !review.busy) void start()
            }}
          >
            <Input aria-label="Web search text" className="w-72" maxLength={200} autoComplete="off" spellCheck={false} placeholder="Product or file name, e.g. serein.exe" value={query} onChange={(e) => setQuery(e.target.value)} disabled={running} />
            <Button type="submit" variant="outline" size="sm" disabled={!value || running || review.busy}>
              {review.busy ? <Spinner className="size-3.5" /> : <Icon icon={FileSearchIcon} className="size-3.5" />}
              {searched ? "Search again…" : "Search the web…"}
            </Button>
            {searched && !running && <span className="text-[11px] text-muted-foreground">Search result added. You can ask now.</span>}
            {!searched && !running && <Muted>Search first; the question can be sent after the result is in.</Muted>}
          </form>
        </>
      )}
      {review.error && <ErrorNotice error={review.error} />}
      {note && <p className="text-[11px] text-med">{note}</p>}
      {job && <JobProgress key={job.id} job={job} title="Web search" onDone={done} onError={() => setRunning(false)} />}
      {need && (
        <ApprovalDialog
          open
          onOpenChange={(o) => !o && setNeed(null)}
          title="Search the web for this text?"
          description="This is the server's exact plan: this request goes to this host and nothing else from this PC is included. The approval is single-use and expires in a few minutes."
          acknowledge="Send exactly this request."
          confirmLabel="Approve and search"
          onConfirm={async (c) => {
            await confirm(c)
            setNeed(null)
          }}
        >
          <IntelPreviewView need={need.need} />
        </ApprovalDialog>
      )}
    </div>
  )
}
