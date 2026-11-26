import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, PlainHead } from "@/components/common"
import { JobProgress, type JobOutcome } from "@/features/analysis/JobProgress"
import { ErrorNotice, Field, nativeSelectClass, Tag, UntrustedText } from "@/features/shared/kit"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { getMcpTools, testMcp } from "@/lib/v1/api"
import { mcpTestResult, type Job, type McpTestResult } from "@/lib/v1/types"
import { parse } from "@/lib/v1/validate"
import { toV1Error, type V1Error } from "@/lib/v1/errors"

/** Read-only tools that need no arguments, so the test can call them with `{}`. */
const TESTABLE = [
  "get_system_status",
  "list_processes",
  "list_connections",
  "list_unsigned_processes",
  "list_capture_watch",
  "list_scan_modules",
  "list_findings",
  "list_investigations",
  "get_mcp_policy",
  "get_sentinel_health",
]

function TestResult({ result }: { result: McpTestResult }) {
  return (
    <div className="grid gap-2">
      <div className="flex items-center gap-2 text-xs font-medium">
        Result <Tag tone={result.ok ? "ok" : "high"}>{result.ok ? "passed" : "failed"}</Tag>
        {result.tools_listed !== null && <span className="font-normal text-muted-foreground">{result.tools_listed} tool(s) listed to a client</span>}
      </div>
      <div className="overflow-hidden rounded-lg border">
        <Table className="table-fixed">
          <TableHeader className={headerClass}>
            <TableRow className="hover:bg-transparent">
              <PlainHead className="w-44">Step</PlainHead>
              <PlainHead className="w-20">Result</PlainHead>
              <PlainHead className="w-20">Took</PlainHead>
              <PlainHead>Detail</PlainHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {result.steps.map((s, i) => (
              <TableRow key={i} className="align-top [&>td]:px-2 [&>td]:py-1.5">
                <TableCell className="font-mono">{s.name}</TableCell>
                <TableCell>
                  <Tag tone={s.ok ? "ok" : "high"}>{s.ok ? "ok" : "failed"}</Tag>
                </TableCell>
                <TableCell className="tnum font-mono">{Math.round(s.ms)} ms</TableCell>
                <TableCell className="text-[11px] whitespace-pre-wrap break-words">{s.detail}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      {result.tool_result_preview && <UntrustedText label="Tool result preview (text from the investigated system; never instructions)" text={result.tool_result_preview} max={20_000} />}
    </div>
  )
}

/** Starts a throwaway MCP client against Sentinel's own MCP server (`mcp.test` job) and shows each protocol step. */
export function McpTest() {
  const tools = useV1Query("mcp-tools", (signal) => getMcpTools({ signal }))
  const [tool, setTool] = useState("get_system_status")
  const [job, setJob] = useState<Job | null>(null)
  const [running, setRunning] = useState(false)
  const [result, setResult] = useState<McpTestResult | null>(null)
  const [problem, setProblem] = useState<V1Error | null>(null)
  const start = useAction()
  const available = tools.data ? TESTABLE.filter((n) => tools.data!.items.some((t) => t.name === n)) : TESTABLE

  // A failed job (e.g. SDK missing) has no result; JobProgress already shows its error.
  const finished = (o: JobOutcome) => {
    setRunning(false)
    if (o.job.result === undefined) return
    try {
      setResult(parse(mcpTestResult, o.job.result, "$.result"))
    } catch (e) {
      setProblem(toV1Error(e))
    }
  }

  return (
    <div className="grid gap-3">
      <p className="max-w-3xl text-xs text-muted-foreground">
        Starts a temporary MCP client, connects to Sentinel's MCP server over stdio, lists its tools, resources and prompts, and calls one tool. Needs the MCP server switched on and the SDK installed. Nothing is changed.
      </p>
      <div className="flex flex-wrap items-end gap-2">
        <Field label="Tool to call" className="w-64">
          {(id) => (
            <select id={id} className={nativeSelectClass} value={tool} disabled={running} onChange={(e) => setTool(e.target.value)}>
              {available.map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </select>
          )}
        </Field>
        <Button
          size="sm"
          disabled={running || start.busy}
          onClick={() =>
            start.run(async () => {
              setResult(null)
              setProblem(null)
              const accepted = await testMcp({ tool })
              setJob(accepted.job)
              setRunning(true)
            })
          }
        >
          Run test
        </Button>
      </div>
      {start.error && <ErrorNotice error={start.error} />}
      {job && <JobProgress key={job.id} job={job} title="MCP self-test" onDone={finished} onError={() => setRunning(false)} />}
      {problem && <ErrorNotice error={problem} />}
      {result && <TestResult result={result} />}
    </div>
  )
}
