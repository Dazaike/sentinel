"""Execution readiness gate for the sandbox package.

There is no switch that says "this backend is safe". Every time a session is about to start (and whenever the UI asks),
the gate is computed from live facts: the backend's own readiness steps (installed, engine running, the dedicated box
exists and its configuration was read back and matches the locked-down settings), the user's acknowledgement that a
shared-kernel sandbox is not a virtual machine, and the foundation action policy for ``sandbox.start``.

Sentinel verifies *configuration*. It does not claim VM-grade isolation, and it never edits a setting to make a check pass.
"""

NETWORK_POLICY = "off"  # the only network mode: no public internet, no simulated internet
ACK_SETTING = "sandbox.shared_kernel_ack"

SHARED_KERNEL_NOTICE = (
    "Sandboxie-Plus is not a virtual machine. Sandboxed programs run on this PC's own Windows kernel (a shared kernel), so a "
    "kernel or driver exploit can escape the sandbox, and malware can detect Sandboxie. Sentinel locks the box down and checks "
    "its configuration, but that is not VM-grade isolation.")

SIMULATED_INTERNET_REASON = ("Simulated internet is reserved for a future dedicated, isolated VM and is not implemented. "
                             "Network policy is always 'off'; there is no public internet mode.")

# What the live gate cannot promise, in plain language (shown next to the setup checklist and in docs).
LIMITATIONS = [
    SHARED_KERNEL_NOTICE,
    "Sentinel reads the box configuration back from Sandboxie and refuses to run if it differs from the locked-down "
    "settings. It cannot prove that Sandboxie enforces those settings without bugs.",
    "Network access is blocked by Sandboxie (device and rule blocks). Blocked attempts are not observable, so a sample that "
    "needs the network will look quiet.",
    "Only folders that hold personal data and credentials are closed to the box. Everything else on this PC stays readable "
    "(Sandboxie's stricter privacy mode needs a supporter certificate).",
    "Telemetry is limited to programs started and files created, changed or deleted in the box. Registry changes, network "
    "attempts and loaded modules are not observed. Quiet is not clean.",
]


def step(sid, title, status, detail, fix=None):
    """One readiness step. ``fix`` is a machine-readable hint the UI turns into a button:
    ``{"action": "start_services"|"prepare_box"|"accept_limits"|"install_sandboxie"|"run_as_admin", "label": str,
    "needs_admin": bool}``."""
    assert status in ("pass", "fail", "unknown")
    return {"id": sid, "title": title, "status": status, "detail": detail, "fix": fix}


def fix(action, label, needs_admin=False):
    return {"action": action, "label": label, "needs_admin": needs_admin}


def readiness_steps(backend, *, acknowledged):
    """Live readiness steps of ``backend`` (class attributes decide support; instance attributes cannot open the gate)."""
    cls = type(backend)
    if getattr(cls, "supports_execution", False) is not True:
        return [step("supported", "Running files is supported", "fail",
                     f"Running files in {getattr(backend, 'name', 'this backend')} is not supported yet; it can only be detected.")]
    steps = list(backend.readiness())
    if getattr(cls, "isolation_model", "") == "shared_kernel":
        steps.append(step("limits_accepted", "You accept the limits", "pass" if acknowledged else "fail",
                          "You accepted that Sandboxie shares this PC's kernel and is not a virtual machine." if acknowledged else
                          "Confirm that you understand Sandboxie shares this PC's kernel and is not a virtual machine.",
                          None if acknowledged else fix("accept_limits", "I understand")))
    return steps


def first_blocker(steps):
    for s in steps:
        if s["status"] != "pass":
            return s
    return None


def execution_block_reason(backend, *, acknowledged=False, steps=None):
    """Why ``backend`` may not run a sample right now (plain language), or ``None`` when every readiness step passes."""
    blocker = first_blocker(readiness_steps(backend, acknowledged=acknowledged) if steps is None else steps)
    return blocker["detail"] if blocker else None
