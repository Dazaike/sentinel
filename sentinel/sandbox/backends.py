"""Sandbox backend interface and the production (detection-only) backends.

Interface (every backend implements it; the service is the only caller):

- ``inspect() -> {"installed", "version", "checks": [check], "limitations": [str], "details": {...}}`` read-only.
- ``config_snapshot() -> dict``   everything that defines the containment configuration (digested into ``config_digest``).
- ``containment_checks(artifact) -> {check_id: (status, detail)}`` for the backend-owned preflight checks.
- ``coverage() -> {category: "observed"|"partial"|"none"}`` telemetry visibility per category.
- ``prepare(session) -> sandbox_ref`` create the dedicated, empty instance for one session (JSON-safe dict).
- ``start(sandbox_ref, artifact, session, read_verified) -> dict`` start the sample inside that instance only.
- ``status(sandbox_ref) -> "prepared"|"running"|"stopped"|"absent"|"unknown"``.
- ``collect(sandbox_ref, cursor) -> {"events": [raw], "cursor", "healthy": bool, "reason"?, "lost": [...]}``.
- ``stop(sandbox_ref) -> dict`` stop *only* the instance named by ``sandbox_ref`` (never a PID from a request).
- ``cleanup(sandbox_ref, preserve_events) -> dict`` remove the instance.

The production backends below never create, start, stop or remove anything: ``prepare``/``start``/``stop`` raise
``feature_unavailable`` and ``cleanup`` is a no-op because nothing was ever created. They contain no code that can
start a process. Execution is additionally refused by ``safety.execution_block_reason`` before any backend call.
"""
import os

from sentinel.foundation.errors import FeatureUnavailable

from .probe import HostProbe, file_version
from .safety import EXECUTION_BLOCKER, NETWORK_POLICY

CHECK_STATUSES = ("pass", "fail", "unknown")
CATEGORIES = ("process", "file", "registry", "network", "module", "enforcement")
# Backend-owned preflight checks (ledger §8b). The service adds artifact_identity and containment_verification.
BACKEND_CHECKS = ("backend_health", "dedicated_session", "network_denial", "host_secrets_isolation", "least_privilege",
                  "host_mappings", "resource_limits", "collector_readiness")


def check(cid, status, detail):
    assert status in CHECK_STATUSES
    return {"id": cid, "status": status, "detail": detail}


class SandboxBackend:
    id = ""
    name = ""
    isolation_model = "unknown"       # "shared_kernel" | "hypervisor" | "test_double"
    production = True
    supports_execution = False        # class constant; read by safety.execution_block_reason
    containment_verified = False      # class constant; read by safety.execution_block_reason

    def inspect(self):
        raise NotImplementedError

    def config_snapshot(self):
        raise NotImplementedError

    def containment_checks(self, artifact):
        raise NotImplementedError

    def coverage(self):
        return {c: "none" for c in CATEGORIES}

    def prepare(self, session):
        raise FeatureUnavailable("sandbox.execution", EXECUTION_BLOCKER)

    def start(self, sandbox_ref, artifact, session, read_verified):
        raise FeatureUnavailable("sandbox.execution", EXECUTION_BLOCKER)

    def status(self, sandbox_ref):
        return "unknown"

    def collect(self, sandbox_ref, cursor):
        return {"events": [], "cursor": cursor, "healthy": False, "reason": "no telemetry collector for this backend", "lost": []}

    def stop(self, sandbox_ref):
        raise FeatureUnavailable("sandbox.execution", EXECUTION_BLOCKER)

    def cleanup(self, sandbox_ref, preserve_events):
        raise FeatureUnavailable("sandbox.execution", EXECUTION_BLOCKER)


class DetectionOnlyBackend(SandboxBackend):
    """Production base: detection and honest checks only. Never creates sandbox resources."""

    def __init__(self, probe=None):
        self.probe = probe or HostProbe()

    def status(self, sandbox_ref):
        return "absent"  # this backend never created an instance

    def cleanup(self, sandbox_ref, preserve_events):
        return {"removed": [], "note": "detection-only backend; no sandbox resources were ever created"}


SBIE_UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Sandboxie-Plus_is1"
SBIE_SERVICE = r"SYSTEM\CurrentControlSet\Services\SbieSvc"
SBIE_DRIVER = r"SYSTEM\CurrentControlSet\Services\SbieDrv"

SANDBOXIE_LIMITATIONS = [
    "Sandboxie-Plus is not a virtual machine: sandboxed programs run on the host's shared kernel, so a kernel or driver "
    "exploit escapes the sandbox. Never treat it as VM-equivalent isolation.",
    "Sandboxie is detectable by samples (injected SbieDll.dll, sandbox-specific objects); evasive samples may behave quietly.",
    "By default a Sandboxie box can read most of the host file system and use the host network stack; Sentinel does not "
    "read, write or validate Sandboxie.ini, so box restrictions are unverified.",
    "Sentinel has no telemetry collector for Sandboxie: process, file, registry, network and module activity would all be "
    "missing.",
    "Detection is read-only (file existence, file version metadata, registry values). Sentinel never runs Sandboxie "
    "binaries and does not query whether the driver or service is currently running.",
]


class SandboxiePlusBackend(DetectionOnlyBackend):
    id = "sandboxie_plus"
    name = "Sandboxie-Plus"
    isolation_model = "shared_kernel"

    def _install_dir(self):
        p = self.probe
        loc = p.reg_value(SBIE_UNINSTALL, "InstallLocation")
        if isinstance(loc, str) and loc.strip():
            return loc.strip().rstrip("\\/"), "registry:uninstall"
        img = p.reg_value(SBIE_SERVICE, "ImagePath")
        if isinstance(img, str):
            s = img.strip().lstrip('"')
            if s.startswith("\\??\\"):
                s = s[4:]
            i = s.lower().find(".exe")
            if i > 0:
                return os.path.dirname(s[:i + 4]), "registry:service"
        for env in ("ProgramW6432", "ProgramFiles"):
            base = p.env(env)
            if base:
                d = os.path.join(base, "Sandboxie-Plus")
                if p.is_file(os.path.join(d, "SbieSvc.exe")):
                    return d, "default_location"
        return None, None

    def inspect(self):
        p = self.probe
        d, how = self._install_dir()
        svc_exe = os.path.join(d, "SbieSvc.exe") if d else None
        drv_sys = os.path.join(d, "SbieDrv.sys") if d else None
        has_svc = bool(svc_exe and p.is_file(svc_exe))
        has_drv = bool(drv_sys and p.is_file(drv_sys))
        installed = has_svc and has_drv
        version, vsrc = (file_version(p, svc_exe), "file_version:SbieSvc.exe") if has_svc else (None, None)
        if not version:
            dv = p.reg_value(SBIE_UNINSTALL, "DisplayVersion")
            version, vsrc = (dv, "registry:DisplayVersion") if isinstance(dv, str) and dv.strip() else (None, None)
        svc_reg = p.reg_value(SBIE_SERVICE, "ImagePath")
        drv_reg = p.reg_value(SBIE_DRIVER, "ImagePath")
        checks = [
            check("installed", "pass" if installed else "fail",
                  "SbieSvc.exe and SbieDrv.sys found" if installed else "Sandboxie-Plus core files not found"),
            check("service_registered", "pass" if svc_reg else ("fail" if installed else "unknown"),
                  "SbieSvc service key present (running state not queried)" if svc_reg else "SbieSvc service key not found"),
            check("driver_registered", "pass" if drv_reg else ("fail" if installed else "unknown"),
                  "SbieDrv driver key present (load state not queried)" if drv_reg else "SbieDrv driver key not found"),
            check("version_known", "pass" if version else "unknown", f"{version} ({vsrc})" if version else "version not determined"),
            check("containment_verified", "fail", "not independently verified (release blocker RB-1)"),
            check("network_denial_verified", "unknown", "Sentinel cannot verify that a box has no network path"),
            check("host_data_isolation_verified", "unknown", "box read access to host files is not validated"),
            check("collector_available", "fail", "no Sentinel telemetry collector exists for Sandboxie"),
            check("launch_implemented", "fail", "box provisioning/launch is not implemented in this release (RB-2)"),
        ]
        return {"installed": installed, "version": version, "checks": checks, "limitations": list(SANDBOXIE_LIMITATIONS),
                "details": {"install_dir_source": how, "version_source": vsrc}}

    def config_snapshot(self):
        info = self.inspect()
        return {"backend": self.id, "installed": info["installed"], "version": info["version"], "box": None,
                "network": NETWORK_POLICY, "sandboxie_ini": "not_read"}

    def containment_checks(self, artifact):
        info = self.inspect()
        return {
            "backend_health": ("pass" if info["installed"] else "fail",
                               "Sandboxie-Plus detected (health of service/driver not queried)" if info["installed"]
                               else "Sandboxie-Plus is not installed"),
            "dedicated_session": ("fail", "dedicated box provisioning is not implemented (RB-2)"),
            "network_denial": ("unknown", "box network restrictions are not verified; Sandboxie uses the host network stack"),
            "host_secrets_isolation": ("unknown", "default boxes can read host files; credential/document isolation unverified"),
            "least_privilege": ("unknown", "token restrictions of a box are not verified"),
            "host_mappings": ("unknown", "Sandboxie.ini is not read; open/read paths to the host are unknown"),
            "resource_limits": ("unknown", "CPU/memory caps for a box are not verified"),
            "collector_readiness": ("fail", "no telemetry collector for Sandboxie (RB-3)"),
        }


WSB_LIMITATIONS = [
    "Windows Sandbox is a lightweight Hyper-V virtual machine: a stronger boundary than Sandboxie, but its containment on "
    "this host is not independently verified.",
    "Networking is enabled by default and folders can be mapped from the host; Sentinel does not generate or validate .wsb "
    "configuration files in this release.",
    "Sentinel has no in-guest telemetry collector for Windows Sandbox; all behavioral categories would be missing.",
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
            check("containment_verified", "fail", "not independently verified (release blocker RB-1)"),
            check("network_denial_verified", "unknown", "no .wsb with <Networking>Disable</Networking> is generated or verified"),
            check("host_data_isolation_verified", "unknown", "mapped folders are not generated or validated"),
            check("collector_available", "fail", "no in-guest telemetry collector exists"),
            check("launch_implemented", "fail", ".wsb generation/launch is not implemented in this release (RB-2)"),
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
        return {
            "backend_health": ("pass" if info["installed"] else "fail",
                               "WindowsSandbox.exe present (feature state not queried)" if info["installed"]
                               else "Windows Sandbox is not available"),
            "dedicated_session": ("fail", ".wsb generation and instance tracking are not implemented (RB-2)"),
            "network_denial": ("unknown", "network-off configuration is not generated or verified"),
            "host_secrets_isolation": ("unknown", "mapped-folder exposure is not verified"),
            "least_privilege": ("unknown", "guest account privileges are not verified"),
            "host_mappings": ("unknown", "no mapping policy is generated or verified"),
            "resource_limits": ("unknown", "memory/CPU caps (MemoryInMB, vGPU) are not generated or verified"),
            "collector_readiness": ("fail", "no in-guest telemetry collector (RB-3)"),
        }


def production_backends(probe=None):
    probe = probe or HostProbe()
    return [SandboxiePlusBackend(probe), WindowsSandboxBackend(probe)]
