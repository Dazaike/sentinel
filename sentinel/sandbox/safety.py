"""Execution safety gate for the sandbox package (Agent 7).

Release decision (lead): NO sample execution in this release. The gate below is the single place that decides whether
any backend may start a session. It is deliberately a *code-level constant*: there is no API route, setting, config
file, environment variable or UI control that can flip it, and nothing in this package writes to it.

``CONTAINMENT_VERIFIED`` may only become ``True`` in a reviewed code change after the independent verification procedure
in ``docs/api/sandbox.md`` (section "Independent verification procedure") has been carried out on the target host and
every release blocker in ``RELEASE_BLOCKERS`` is closed. Even then a backend must also declare
``containment_verified = True`` and ``supports_execution = True`` on its class; the production backends declare neither.
"""

CONTAINMENT_VERIFIED = False  # RELEASE BLOCKER RB-1. Code constant only; never derived from settings, config or requests.

NETWORK_POLICY = "off"  # the only network mode this release supports; no public internet, no simulated internet

EXECUTION_BLOCKER = ("Sample execution is disabled in this release: no sandbox backend's containment has been independently "
                     "verified (release blocker RB-1). Sentinel only detects sandbox backends and runs read-only preflight checks.")

SIMULATED_INTERNET_REASON = ("Simulated internet is reserved for a future dedicated, isolated VM and is not implemented. "
                             "Network policy is always 'off'; there is no public internet mode.")

RELEASE_BLOCKERS = [
    {"id": "RB-1", "title": "Containment not independently verified",
     "detail": "sentinel.sandbox.safety.CONTAINMENT_VERIFIED is False. No backend has passed the independent verification "
               "procedure on this host."},
    {"id": "RB-2", "title": "No launch implementation for production backends",
     "detail": "Sandboxie-Plus box provisioning and Windows Sandbox .wsb generation/launch are not implemented. Both would "
               "change host configuration and must be designed and reviewed separately."},
    {"id": "RB-3", "title": "No telemetry collector for production backends",
     "detail": "There is no ETW, driver or in-guest collector. Without one every behavioral category would be missing, so a "
               "session could not produce meaningful evidence."},
    {"id": "RB-4", "title": "Network denial not verified",
     "detail": "Sentinel cannot prove that a sandboxed sample has no network path (Sandboxie shares the host network stack; "
               "Windows Sandbox networking is on unless a .wsb disables it)."},
    {"id": "RB-5", "title": "Host data exposure not verified",
     "detail": "Sandboxie boxes read most of the host file system by default; Windows Sandbox mapped folders expose host "
               "paths. No-access-to-credentials/documents is unverified."},
    {"id": "RB-6", "title": "Action policy keeps sandbox.start disabled",
     "detail": "The foundation action policy ships sandbox.start disabled. It must stay disabled until RB-1..RB-5 are closed."},
]


def execution_block_reason(backend):
    """Return why ``backend`` may not execute a sample, or ``None`` if every code-level gate is open.

    Reads class attributes (not instance attributes) so a runtime object cannot talk its way past the gate."""
    if CONTAINMENT_VERIFIED is not True:
        return EXECUTION_BLOCKER
    cls = type(backend)
    if getattr(cls, "containment_verified", False) is not True:
        return f"Containment of backend '{getattr(backend, 'id', '?')}' has not been independently verified."
    if getattr(cls, "supports_execution", False) is not True:
        return f"Backend '{getattr(backend, 'id', '?')}' has no execution implementation in this release."
    return None
