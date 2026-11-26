/**
 * Sandbox setup: the four-step checklist (installed → engine running → safe box ready → you accept the limits) and the
 * fix buttons that turn a failing check's machine-readable `fix` hint into one user-clicked, approval-gated action.
 * Nothing here runs a file, and nothing runs without a click: starting the engine and preparing the box each need a
 * `sandbox.setup` approval; accepting the limits is one recorded setting.
 */
import { useState, type ReactNode } from "react"
import { Alert02Icon, CheckmarkCircle02Icon, CircleIcon } from "@hugeicons/core-free-icons"
import { Button } from "@/components/ui/button"
import { useDialogs } from "@/components/confirm"
import { Icon } from "@/components/common"
import { ApprovalDialog } from "@/features/analysis/ApprovalDialog"
import { CopyButton, ErrorNotice, JsonText, Muted, Tag, Unavailable } from "@/features/shared/kit"
import { useAction } from "@/features/shared/useV1"
import { setSetting } from "@/lib/v1/api"
import { draftSandboxSetup, issueApproval, runSandboxSetup } from "@/lib/v1/approvals"
import type { V1Error } from "@/lib/v1/errors"
import type { SandboxFix, SandboxStatus, SandboxStep } from "@/lib/v1/types"

export const ACK_SETTING = "sandbox.shared_kernel_ack"
export const FADE_IN = "animate-in fade-in slide-in-from-bottom-1 duration-200 motion-reduce:animate-none"

export const SHARED_KERNEL_TEXT =
  "Sandboxie-Plus is not a virtual machine. The file runs on your PC's own Windows kernel, inside a locked box: the network is off, personal folders are closed and administrator rights are removed. " +
  "A flaw in Windows or in Sandboxie could still let a bad file out, and malware can notice it is inside Sandboxie. For files you really distrust, use a virtual machine instead."

const STEP_ORDER = ["installed", "engine_running", "box_ready", "limits_accepted"] as const

/** One sentence per step: what it is, in plain words (the server's own `detail` is shown underneath when it is not done). */
const STEP_EXPLAIN: Record<string, string> = {
  installed: "Sandboxie-Plus is a free program that runs a file inside a sealed box so it cannot change your PC.",
  engine_running: "Sandboxie's engine (a Windows driver and service) has to be running to build the box and watch what happens in it.",
  box_ready: "Sentinel prepares one dedicated box, SentinelLab: network off, no administrator rights, your personal folders closed.",
  limits_accepted: "The box protects your PC well, but it is not a virtual machine. Confirm that you understand the limits.",
}

const STEP_TITLE: Record<string, string> = {
  installed: "Sandboxie-Plus is installed",
  engine_running: "The engine is running",
  box_ready: "The safe box is ready",
  limits_accepted: "You accept the limits",
  policy: "Running files is allowed",
}

export type SetupNote = { ok: boolean; text: string }

/**
 * Fix actions as one hook: `trigger(fix)` opens the right confirmation, `dialog` must be rendered once, `note` is the
 * plain-language result of the last setup step (shown by the caller).
 */
export function useSandboxFixes(onChanged: () => void): SandboxFixes {
  const { confirm } = useDialogs()
  const [step, setStep] = useState<"start_services" | "prepare_box" | null>(null)
  const [note, setNote] = useState<SetupNote | null>(null)
  const act = useAction()

  const trigger = async (fix: SandboxFix) => {
    setNote(null)
    if (fix.action === "start_services" || fix.action === "prepare_box") {
      setStep(fix.action)
    } else if (fix.action === "accept_limits") {
      const ok = await confirm({ title: "Accept the limits of the sandbox?", description: SHARED_KERNEL_TEXT, action: "I understand" })
      if (!ok) return
      await act.run(async () => {
        await setSetting(ACK_SETTING, true)
        onChanged()
      })
    }
  }

  const dialog = (
    <ApprovalDialog
      open={step !== null}
      onOpenChange={(o) => !o && setStep(null)}
      title={step === "start_services" ? "Start the Sandboxie engine?" : "Prepare the safe box?"}
      description={
        step === "start_services"
          ? "Sandboxie needs its driver and service running. Starting them needs administrator rights. No file runs."
          : "Sentinel creates (or resets) one box named SentinelLab and checks its settings by reading them back. No file runs."
      }
      acknowledge={step === "start_services" ? "I want to start the Sandboxie engine." : "I want Sentinel to prepare the SentinelLab box."}
      confirmLabel={step === "start_services" ? "Start engine" : "Prepare box"}
      onConfirm={async (c) => {
        if (!step) return
        const approval = await issueApproval(draftSandboxSetup(step), c)
        const res = await runSandboxSetup(step, { approval, confirmation: c })
        setNote({ ok: res.setup.ok, text: res.setup.message })
        onChanged()
      }}
    >
      {step === "start_services" ? (
        <ul className="grid gap-1 pl-5 text-xs list-disc text-muted-foreground">
          <li>Starts two Windows services: SbieDrv (driver) and SbieSvc (service). Nothing else on your PC changes.</li>
          <li>If Sentinel is not running as administrator, Windows refuses. Then open Sandboxie-Plus from the Start menu and start its engine there, or restart Sentinel as administrator.</li>
        </ul>
      ) : (
        <ul className="grid gap-1 pl-5 text-xs list-disc text-muted-foreground">
          <li>Only the box SentinelLab changes. No other box and no global Sandboxie setting is touched.</li>
          <li>Network off, administrator rights removed, a limit on programs and memory.</li>
          <li>Closed to the box: Documents, Desktop, Downloads, Pictures, saved passwords and keys, browser profiles, and Sentinel&apos;s own database.</li>
          <li>Editing Sandboxie&apos;s configuration needs administrator rights. Sentinel then reads every setting back and refuses to run files if any differ.</li>
        </ul>
      )}
      {step && (
        <details>
          <summary className="cursor-pointer text-[11px] text-muted-foreground">Approval request (sent exactly as shown)</summary>
          <JsonText value={{ ...draftSandboxSetup(step), confirm: true }} className="mt-1" />
        </details>
      )}
    </ApprovalDialog>
  )

  return { trigger, dialog, busy: act.busy, error: act.error, note, clearNote: () => setNote(null) }
}

export interface SandboxFixes {
  /** Opens the confirmation for a fix hint (a no-op for hints without a button). */
  trigger: (fix: SandboxFix) => Promise<void>
  /** The setup approval dialog; render it once next to the buttons. */
  dialog: ReactNode
  busy: boolean
  error: V1Error | null
  /** Plain-language result of the last setup step. */
  note: SetupNote | null
  clearNote: () => void
}

/** The button for one `fix` hint. `install_sandboxie` shows the download address to copy (Sentinel never opens it itself); `run_as_admin` has no button. */
export function FixButton({ fix, fixes, size = "sm", variant = "default" }: { fix: SandboxFix; fixes: SandboxFixes; size?: "sm" | "default"; variant?: "default" | "outline" }) {
  if (fix.action === "install_sandboxie") {
    return (
      <span className="flex items-center gap-1.5">
        <span className="font-mono text-[11px]">sandboxie-plus.com</span>
        <CopyButton value="https://sandboxie-plus.com/" label="Copy address" />
      </span>
    )
  }
  if (fix.action === "run_as_admin") return null
  return (
    <Button size={size} variant={variant} disabled={fixes.busy} onClick={() => void fixes.trigger(fix)}>
      {fix.label || fix.action.replace(/_/g, " ")}
    </Button>
  )
}

function StepIcon({ status }: { status: string }) {
  if (status === "pass") return <Icon icon={CheckmarkCircle02Icon} className="size-4 text-ok" />
  if (status === "fail") return <Icon icon={Alert02Icon} className="size-4 text-med" />
  return <Icon icon={CircleIcon} className="size-4 text-muted-foreground" />
}

const STEP_TAG: Record<string, { label: string; tone?: "ok" | "med" }> = {
  pass: { label: "Done", tone: "ok" },
  fail: { label: "Needs attention", tone: "med" },
  unknown: { label: "Waiting" },
}

function StepRow({ n, step, fixes }: { n: number; step: SandboxStep; fixes: SandboxFixes }) {
  const done = step.status === "pass"
  const tag = STEP_TAG[step.status] ?? STEP_TAG.unknown
  return (
    <li className={`flex items-start gap-3 rounded-md px-2 py-2 transition-colors ${done ? "" : "bg-med/6"}`} aria-label={`Step ${n}: ${STEP_TITLE[step.id] ?? step.id}`}>
      <span className="mt-0.5">
        <StepIcon status={step.status} />
      </span>
      <div className="grid min-w-0 flex-1 gap-0.5">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-medium">
            {n}. {STEP_TITLE[step.id] ?? step.title ?? step.id}
          </span>
          <Tag tone={tag.tone}>{tag.label}</Tag>
        </div>
        {STEP_EXPLAIN[step.id] && <p className="text-muted-foreground">{STEP_EXPLAIN[step.id]}</p>}
        {!done && step.detail && <p className="break-words text-med">{step.detail}</p>}
      </div>
      {!done && step.fix && (
        <div className="shrink-0 self-center">
          <FixButton fix={step.fix} fixes={fixes} />
        </div>
      )}
    </li>
  )
}

/** The "Sandbox setup" card. Shows only server-reported facts; a fix button appears exactly where the server gave a `fix`. */
export function SetupCard({ status, onChanged, fixes }: { status: SandboxStatus; onChanged: () => void; fixes: SandboxFixes }) {
  const setup = status.setup
  if (!setup) {
    return <Unavailable title="No sandbox can run files on this PC" reason={status.execution.reason ?? "The server reports no sandbox backend that can run files."} />
  }
  const byId = new Map(setup.steps.map((s) => [s.id, s]))
  const rows = [...STEP_ORDER.map((id) => byId.get(id)).filter((s): s is SandboxStep => !!s), ...setup.steps.filter((s) => !(STEP_ORDER as readonly string[]).includes(s.id))]
  const left = rows.filter((s) => s.status !== "pass").length
  return (
    <section aria-labelledby="sbx-setup" className={`grid gap-2 rounded-lg border px-3 py-2.5 text-xs ${FADE_IN}`}>
      <div className="flex flex-wrap items-center gap-2">
        <h2 id="sbx-setup" className="text-sm font-medium">
          Sandbox setup
        </h2>
        <Tag tone={setup.ready ? "ok" : "med"}>{setup.ready ? "Ready" : `${left} step${left === 1 ? "" : "s"} left`}</Tag>
        <Muted className="ml-auto">{setup.name}</Muted>
        <Button variant="ghost" size="xs" onClick={onChanged}>
          Check again
        </Button>
      </div>
      <ol className="grid gap-1">
        {rows.map((s, i) => (
          <StepRow key={s.id} n={i + 1} step={s} fixes={fixes} />
        ))}
      </ol>
      {fixes.note && (
        <p role="status" className={`rounded-md border px-2.5 py-1.5 ${fixes.note.ok ? "border-ok/40 text-ok" : "border-med/40 text-med"}`}>
          {fixes.note.text}
        </p>
      )}
      {fixes.error && <ErrorNotice error={fixes.error} />}
    </section>
  )
}
