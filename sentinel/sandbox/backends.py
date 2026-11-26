"""Sandbox backend interface and the Windows Sandbox (detection-only) backend. The executing backend is in ``sandboxie.py``.

Interface (every backend implements it; the service is the only caller):

- ``inspect() -> {"installed", "version", "checks": [check], "limitations": [str], "details": {...}}``.
- ``readiness() -> [step]`` live readiness steps (see ``safety.step``); the service adds the user acknowledgement.
- ``config_snapshot() -> dict``   everything that defines the containment configuration (digested into ``config_digest``).
- ``containment_checks(artifact) -> {check_id: (status, detail[, fix])}`` for the backend-owned preflight checks.
- ``coverage() -> {category: "observed"|"partial"|"none"}`` telemetry visibility per category.
- ``prepare(session) -> sandbox_ref`` the tracked identity of the instance used for one session (JSON-safe dict).
- ``start(sandbox_ref, artifact, session, read_verified) -> dict`` start the sample inside that instance only.
- ``status(sandbox_ref) -> "prepared"|"running"|"stopped"|"absent"|"unknown"``.
- ``collect(sandbox_ref, cursor) -> {"events": [raw], "cursor", "healthy": bool, "reason"?, "lost": [...]}``.
- ``stop(sandbox_ref) -> dict`` stop *only* the instance named by ``sandbox_ref`` (never a PID from a request).
- ``cleanup(sandbox_ref, preserve_events) -> dict`` remove the instance's contents and staging.
- ``setup_preview(step)`` / ``setup(step)`` for the user-approved setup steps named in ``setup_steps``.
- ``invalidate()`` drop cached live reads (called before a start-time re-check).

Class attributes: ``id``, ``name``, ``isolation_model``, ``production``, ``supports_execution`` (read from the class by
the gate), ``single_instance`` (one active session at a time), ``readiness_cache_s``, ``setup_steps``.
"""
import os

from sentinel.foundation.errors import FeatureUnavailable

from .probe import HostProbe, file_version
from .safety import NETWORK_POLICY

CHECK_STATUSES = ("pass", "fail", "unknown")
CATEGORIES = ("process", "file", "registry", "network", "module", "enforcement")
# Backend-owned preflight checks. The service adds artifact_identity and execution_gate.
BACKEND_CHECKS = ("backend_health", "dedicated_session", "network_denial", "host_secrets_isolation", "least_privilege",
                  "host_mappings", "resource_limits", "collector_readiness")
NOT_SUPPORTED = "running files in this backend is not supported"


class BackendError(RuntimeError):
    """A backend failure whose message is plain language and safe to show the user (no paths from the sample)."""


def check(cid, status, detail):
    assert status in CHECK_STATUSES
    return {"id": cid, "status": status, "detail": detail}


class SandboxBackend:
    id = ""
    name = ""
    isolation_model = "unknown"       # "shared_kernel" | "hypervisor" | "test_double"
    production = True
    supports_execution = False        # class constant; read by safety.readiness_steps
    single_instance = False           # True: one fixed container, so only one session may be active at a time
    readiness_cache_s = 0.0           # >0: readiness is expensive; the service may reuse a result this many seconds
    setup_steps = ()

    def inspect(self):
        raise NotImplementedError

    def readiness(self):
        return []

    def invalidate(self):
        return None

    def config_snapshot(self):
        raise NotImplementedError

    def containment_checks(self, artifact):
        raise NotImplementedError

    def coverage(self):
        return {c: "none" for c in CATEGORIES}

    def setup_preview(self, step):
        raise FeatureUnavailable("sandbox.setup", NOT_SUPPORTED)

    def setup(self, step):
        raise FeatureUnavailable("sandbox.setup", NOT_SUPPORTED)

    def prepare(self, session):
        raise FeatureUnavailable("sandbox.execution", NOT_SUPPORTED)

    def start(self, sandbox_ref, artifact, session, read_verified):
        raise FeatureUnavailable("sandbox.execution", NOT_SUPPORTED)

    def status(self, sandbox_ref):
        return "unknown"

    def collect(self, sandbox_ref, cursor):
        return {"events": [], "cursor": cursor, "healthy": False, "reason": "no telemetry collector for this backend", "lost": []}

    def stop(self, sandbox_ref):
        raise FeatureUnavailable("sandbox.execution", NOT_SUPPORTED)

    def cleanup(self, sandbox_ref, preserve_events):
        raise FeatureUnavailable("sandbox.execution", NOT_SUPPORTED)


class DetectionOnlyBackend(SandboxBackend):
    """Detection and honest checks only. Never creates, starts, stops or removes anything."""

    def __init__(self, probe=None):
        self.probe = probe or HostProbe()

    def status(self, sandbox_ref):
        return "absent"  # this backend never created an instance

    def cleanup(self, sandbox_ref, preserve_events):
        return {"removed": [], "note": "detection-only backend; no sandbox resources were ever created"}


WSB_LIMITATIONS = [
    "Windows Sandbox is a lightweight Hyper-V virtual machine: a stronger boundary than Sandboxie. Running files in it is not "
    "supported yet; Sentinel only detects it.",
    "Networking is enabled by default and folders can be mapped from the host; Sentinel does not generate or validate .wsb "
    "configuration files.",
    "Sentinel has no in-guest telemetry collector for Windows Sandbox.",
    "Only one Windows Sandbox instance can run at a time and it is disposable; its contents are lost when it closes.",
    "Detection is read-only: WindowsSandbox.exe existence, its version metadata and Windows edition from the registry. "
    "Sentinel does not run DISM or query or change optional features.",
]
NT_CURRENT = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"


class WindowsSandboxBackend(DetectionOnlyBackend):
    id = "windows_sandbox"
    name = "Windows Sandbox"
    isolation_model = "hypervisor"

    def _exe(self):
        root = self.probe.env("SystemRoot") or self.probe.env("windir")
        if not root:
            return None, False
        for sub in ("System32", "Sysnative"):  # Sysnative: 32-bit interpreters see the real System32 there
            path = os.path.join(root, sub, "WindowsSandbox.exe")
            if self.probe.is_file(path):
                return path, True
        return os.path.join(root, "System32", "WindowsSandbox.exe"), False

    def inspect(self):
        p = self.probe
        exe, present = self._exe()
        version = file_version(p, exe) if present else None
        edition = p.reg_value(NT_CURRENT, "EditionID")
        build = p.reg_value(NT_CURRENT, "CurrentBuild")
        checks = [
            check("installed", "pass" if present else ("fail" if exe else "unknown"),
                  "WindowsSandbox.exe found" if present else
                  ("WindowsSandbox.exe not found (optional feature likely not enabled)" if exe else "SystemRoot unknown")),
            check("version_known", "pass" if version else "unknown", version or "version not determined"),
            check("feature_state", "unknown", "optional feature state is not queried (no DISM)"),
            check("execution_supported", "fail", "running files in Windows Sandbox is not supported yet (detection only)"),
        ]
        return {"installed": present, "version": version, "checks": checks, "limitations": list(WSB_LIMITATIONS),
                "details": {"edition": edition if isinstance(edition, str) else None,
                            "build": str(build) if isinstance(build, (str, int)) else None}}

    def config_snapshot(self):
        info = self.inspect()
        return {"backend": self.id, "installed": info["installed"], "version": info["version"], "wsb": None,
                "network": NETWORK_POLICY, "mapped_folders": None}

    def containment_checks(self, artifact):
        info = self.inspect()
        why = "Windows Sandbox is detection-only: running files in it is not supported yet"
        return {
            "backend_health": ("pass" if info["installed"] else "fail",
                               "WindowsSandbox.exe present (feature state not queried)" if info["installed"]
                               else "Windows Sandbox is not available"),
            "dedicated_session": ("fail", why),
            "network_denial": ("unknown", why),
            "host_secrets_isolation": ("unknown", why),
            "least_privilege": ("unknown", why),
            "host_mappings": ("unknown", why),
            "resource_limits": ("unknown", why),
            "collector_readiness": ("fail", "no in-guest telemetry collector for Windows Sandbox"),
        }


def production_backends(probe=None, *, runner=None, procs=None, files=None, data_dir=None, **seams):
    """The Sandboxie-Plus backend (can run files) and the Windows Sandbox backend (detection only).

    ``runner``/``procs``/``files`` are the host seams (real ones by default); ``data_dir`` is Sentinel's data folder, under
    which the staging folder lives and whose database/backups/uploads are closed to the box."""
    from .sandboxie import SandboxiePlusBackend
    probe = probe or HostProbe()
    return [SandboxiePlusBackend(probe, runner=runner, procs=procs, files=files, data_dir=data_dir, **seams),
            WindowsSandboxBackend(probe)]
