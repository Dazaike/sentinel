import { Switch } from "@/components/ui/switch"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { headerClass, PlainHead } from "@/components/common"
import { useDialogs } from "@/components/confirm"
import { ErrorNotice, Field, Loading, Muted, nativeSelectClass, Tag } from "@/features/shared/kit"
import { useAction, useV1Query } from "@/features/shared/useV1"
import { getMcpTools, setSetting } from "@/lib/v1/api"
import { MCP_PROFILE_LABEL, MCP_TIERS, type McpTier, type McpTool } from "@/lib/v1/types"

const TIER_TITLE: Record<McpTier, string> = {
  read_only: "Read only tools",
  investigation: "Investigation tools",
  remediation: "Remediation tools (every call needs your approval)",
}

const PROFILE_HINT: Record<McpTier, string> = {
  read_only: "Look but never change anything: read live data, scan results, investigations and history.",
  investigation: "Also create and update investigations, run scans and static analysis, take baselines and look up hashes (after your approval).",
  remediation: "Also allow the remediation tools below, but only the ones you switch on, and each call still waits for your approval.",
}

const DENIED_TEXT: Record<string, string> = {
  profile: "needs a higher profile",
  disabled: "switched off",
  not_enabled: "not switched on",
}

function ProfilePick({ label, hint, value, onChange, disabled }: { label: string; hint: string; value: McpTier; onChange: (v: McpTier) => void; disabled: boolean }) {
  return (
    <Field label={label} hint={`${hint} ${PROFILE_HINT[value]}`}>
      {(id) => (
        <select id={id} className={nativeSelectClass} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value as McpTier)}>
          {MCP_TIERS.map((t) => (
            <option key={t} value={t}>
              {MCP_PROFILE_LABEL[t]}
            </option>
          ))}
        </select>
      )}
    </Field>
  )
}

/** Profiles for external clients and the Sentinel agent, plus per-tool switches (`mcp.disabled_tools`, `mcp.remediation_tools`). */
export function McpPermissions() {
  const { confirm } = useDialogs()
  const q = useV1Query("mcp-tools", (signal) => getMcpTools({ signal }))
  const act = useAction()
  if (q.loading && !q.data) return <Loading />
  if (q.error) return <ErrorNotice error={q.error} onRetry={q.reload} />
  if (!q.data) return null
  const { items, profile, agent_profile, enabled } = q.data

  const save = (key: string, value: unknown) =>
    act.run(async () => {
      await setSetting(key, value)
      q.reload()
    })
  const names = (pick: (t: McpTool) => boolean) => items.filter(pick).map((t) => t.name)

  const toggle = async (t: McpTool, on: boolean) => {
    if (t.tier !== "remediation") {
      await save(
        "mcp.disabled_tools",
        on ? names((x) => x.disabled && x.name !== t.name) : names((x) => x.disabled || x.name === t.name),
      )
      return
    }
    if (
      on &&
      !(await confirm({
        title: `Allow "${t.title}"?`,
        description:
          "Clients on the Remediation profile may then ask for this action. Nothing happens until you approve each request under Pending approvals, where you see exactly what will be done.",
        action: "Allow",
        destructive: true,
      }))
    )
      return
    if (on && t.disabled) await save("mcp.disabled_tools", names((x) => x.disabled && x.name !== t.name))
    await save("mcp.remediation_tools", on ? names((x) => x.remediation_enabled || x.name === t.name) : names((x) => x.remediation_enabled && x.name !== t.name))
  }

  return (
    <div className="grid gap-3">
      {!enabled && <Muted>The MCP server is switched off, so no tool can be called whatever is set here. You can still prepare permissions.</Muted>}
      <div className="grid gap-3 sm:grid-cols-2">
        <ProfilePick
          label="Profile for external clients"
          hint="Applies to OMP, Claude Code, Codex and any other client that connects."
          value={profile}
          disabled={act.busy}
          onChange={async (v) => {
            if (
              v === "remediation" &&
              !(await confirm({
                title: "Allow remediation for external clients?",
                description: "Remediation tools stay off until you switch each one on below, and every call still needs your approval. Agents could still ask for them.",
                action: "Use Remediation",
                destructive: true,
              }))
            )
              return
            await save("mcp.profile", v)
          }}
        />
        <ProfilePick
          label="Profile for the Sentinel agent"
          hint="Applies to Sentinel's own autonomous agent while one of its runs is active."
          value={agent_profile}
          disabled={act.busy}
          onChange={(v) => save("mcp.agent_profile", v)}
        />
      </div>
      {act.error && <ErrorNotice error={act.error} />}
      {MCP_TIERS.map((tier) => {
        const rows = items.filter((t) => t.tier === tier)
        const on = rows.filter((t) => (tier === "remediation" ? t.remediation_enabled && !t.disabled : !t.disabled)).length
        return (
          <details key={tier} open={tier === "remediation"} className="rounded-lg border">
            <summary className="cursor-pointer px-3 py-2 text-xs font-medium">
              {TIER_TITLE[tier]}{" "}
              <span className="font-normal text-muted-foreground">
                · {on} of {rows.length} switched on
              </span>
            </summary>
            <Table className="table-fixed">
              <TableHeader className={headerClass}>
                <TableRow className="hover:bg-transparent">
                  <PlainHead>Tool</PlainHead>
                  <PlainHead className="w-28">Approval</PlainHead>
                  <PlainHead className="w-16">On</PlainHead>
                  <PlainHead className="w-44">Right now</PlainHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((t) => (
                  <TableRow key={t.name} className="align-top [&>td]:px-2 [&>td]:py-1.5">
                    <TableCell className="whitespace-normal">
                      <div className="text-xs">
                        {t.title} <span className="font-mono text-[11px] text-muted-foreground">{t.name}</span>
                      </div>
                      <div className="text-[11px] text-muted-foreground">{t.description}</div>
                    </TableCell>
                    <TableCell className="whitespace-normal text-[11px]">{t.needs_approval ? "each call" : "none"}</TableCell>
                    <TableCell>
                      <Switch
                        size="sm"
                        aria-label={`Allow ${t.name}`}
                        checked={tier === "remediation" ? t.remediation_enabled && !t.disabled : !t.disabled}
                        disabled={act.busy}
                        onCheckedChange={(v) => toggle(t, v)}
                      />
                    </TableCell>
                    <TableCell>
                      {t.effective.allowed ? <Tag tone="ok">available</Tag> : <Tag>{DENIED_TEXT[t.effective.reason ?? ""] ?? "unavailable"}</Tag>}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </details>
        )
      })}
    </div>
  )
}
