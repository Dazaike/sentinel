"""Sandboxie-Plus backend: runs a staged copy of a file inside ONE dedicated, locked-down box and watches it.

What Sentinel does, and only this:

- Reads state: install files, the ``SbieDrv``/``SbieSvc`` state (``sc query``) and the box configuration as the engine holds
  it (``SbieIni.exe query``). The configuration is *read back* and compared with the expected locked-down settings.
- Setup (user click + approval only): ``sc start`` for the two services, and ``SbieIni.exe set/append`` on the single box
  section ``SentinelLab``. No other section, no global setting and no other service is ever written.
- Launch: ``Start.exe /box:SentinelLab /silent /hide_window <staged copy>`` with a curated environment, never ``/elevate``.
- Scoped stop: ``Start.exe /box:SentinelLab /terminate`` (this box only), confirmed with ``/listpids`` and the host process list.
- Cleanup: terminate, ``Start.exe /box:SentinelLab delete_sandbox_silent``, then Sentinel's own staging folder.
- Telemetry: poll ``/listpids`` (+ host process info) for programs, and diff the box file container for file activity.

Honest limits: Sandboxie shares the host kernel; network blocking is Sandboxie's, and blocked attempts are invisible;
registry, network and module activity are not observed; short-lived programs and files between two polls can be missed.
"""
import ntpath
import re
import threading
import time
from datetime import datetime, timezone

from sentinel.foundation.util import digest, iso

from . import safety
from .backends import BackendError, DetectionOnlyBackend, check
from .host import LAUNCH_ENV_KEYS, MAX_SNAPSHOT_ENTRIES, CommandRunner, HostFiles
from .probe import file_version
from .procinfo import ProcessInfo

BOX = "SentinelLab"
SBIE_UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Sandboxie-Plus_is1"
SBIE_SERVICE = r"SYSTEM\CurrentControlSet\Services\SbieSvc"
SBIE_DRIVER = r"SYSTEM\CurrentControlSet\Services\SbieDrv"
DRIVER_NAME, SERVICE_NAME = "SbieDrv", "SbieSvc"

# Sandboxie's own helper programs run inside every box; they are not the sample's behavior.
HELPER_IMAGES = ("sandboxierpcss.exe", "sandboxiedcomlaunch.exe", "sandboxiecrypto.exe", "sandboxiewuau.exe",
                 "sandboxiebits.exe")

# Kernel-enforced network lockout: the same device list Sandboxie-Plus uses for "block by denying access to network devices".
NETWORK_DEVICE_PATHS = (r"\Device\afd*", r"\Device\ip", r"\Device\ip6", r"\Device\udp", r"\Device\udp6", r"\Device\tcp",
                        r"\Device\tcp6", r"\Device\http\*", r"\Device\rawip", r"\Device\rawip6", r"\Device\nsi")
# Personal-data and credential locations closed to the box (Sandboxie variables are expanded by Sandboxie itself).
PERSONAL_PATHS = (
    "%Personal%", "%Desktop%", "%{374DE290-123F-4565-9164-39C4925E467B}%",
    r"%USERPROFILE%\Pictures", r"%USERPROFILE%\Videos", r"%USERPROFILE%\Music", r"%USERPROFILE%\OneDrive",
    r"%USERPROFILE%\.ssh", r"%USERPROFILE%\.aws", r"%USERPROFILE%\.azure", r"%USERPROFILE%\.kube", r"%USERPROFILE%\.docker",
    r"%USERPROFILE%\.gnupg", r"%USERPROFILE%\.config\gh", r"%USERPROFILE%\.git-credentials",
    r"%AppData%\Microsoft\Credentials", r"%AppData%\Microsoft\Protect", r"%AppData%\Microsoft\Vault",
    r"%Local AppData%\Microsoft\Credentials", r"%Local AppData%\Microsoft\Vault",
    r"%Local AppData%\Google\Chrome\User Data", r"%Local AppData%\Microsoft\Edge\User Data",
    r"%Local AppData%\BraveSoftware", r"%Local AppData%\Vivaldi", r"%AppData%\Mozilla\Firefox", r"%AppData%\Opera Software",
    r"%AppData%\Signal", r"%AppData%\Discord", r"%AppData%\Telegram Desktop",
)
PROCESS_LIMIT = 64
PROCESS_MEMORY_LIMIT = 1 << 30
TOTAL_MEMORY_LIMIT = 2 << 30
CONFIG_LEVEL = "10"
FILE_ROOT = r"%SystemDrive%\Sandbox\%USER%\%SANDBOX%"
# Settings that open the host to the box. None may exist in the box section or (as a fallback) in GlobalSettings.
MAPPING_SETTINGS = ("OpenFilePath", "OpenKeyPath", "OpenIpcPath", "OpenPipePath", "OpenWinClass", "OpenClsid", "ReadFilePath",
                    "ReadKeyPath", "ReadIpcPath", "WriteFilePath", "WriteKeyPath", "WriteIpcPath", "NormalFilePath",
                    "NormalKeyPath", "NormalIpcPath", "OpenProtectedStorage", "OpenSamEndpoint", "OpenLsaEndpoint")
SESSION_ID = re.compile(r"^sbx_[0-9a-f]{28}$")
CACHE_TTL_S = 2.0
POLL_MIN_INTERVAL_S = 0.4
MAX_EVENTS_PER_POLL = 2000
STAGE_NAME = re.compile(r"[^A-Za-z0-9._-]")
RESERVED_STAGE = re.compile(r"(?i)^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$")

SANDBOXIE_LIMITATIONS = [
    safety.SHARED_KERNEL_NOTICE,
    "Sandboxie is detectable by samples (injected SbieDll.dll, sandbox-specific objects); evasive samples may behave quietly.",
    "Network access is blocked by Sandboxie rules and denied devices; blocked attempts cannot be observed. Sandboxie's WFP "
    "enforcement is a separate global option Sentinel does not change.",
    "Only personal-data and credential folders are closed to the box; the rest of the PC stays readable. Sandboxie's "
    "privacy mode (read blocking everywhere) needs a supporter certificate.",
    "Telemetry is limited to programs started (polled) and files created, changed or deleted in the box container. Registry, "
    "network and module activity are not observed, and short-lived programs or files between polls can be missed.",
    "Starting Sandboxie's engine and editing the box need administrator rights. The sample itself never runs as administrator "
    "(DropAdminRights) and never gets Sentinel's environment variables.",
]


def box_spec(data_dir=None):
    """The expected locked-down box configuration: ``{setting name: [values]}`` (insertion ordered)."""
    closed = list(NETWORK_DEVICE_PATHS) + list(PERSONAL_PATHS)
    if data_dir and ntpath.isabs(data_dir) and "%" not in data_dir:
        d = ntpath.normpath(data_dir)
        closed += [ntpath.join(d, "sentinel.db*"), ntpath.join(d, "backups"), ntpath.join(d, "uploads")]
    return {"Enabled": ["y"], "ConfigLevel": [CONFIG_LEVEL], "FileRootPath": [FILE_ROOT], "DropAdminRights": ["y"],
            "BlockNetworkFiles": ["y"], "AllowNetworkAccess": ["n"], "NetworkAccess": ["*,Block"],
            "ProcessLimit": [str(PROCESS_LIMIT)], "ProcessMemoryLimit": [str(PROCESS_MEMORY_LIMIT)],
            "TotalMemoryLimit": [str(TOTAL_MEMORY_LIMIT)], "ClosedFilePath": closed}


def _norm(values):
    return {v.strip().lower() for v in values}


def parse_pids(text):
    """``/listpids`` output: first line is the count, then one PID per line. ``None`` if the output is not that shape."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    if not lines:
        return []
    if not all(ln.isdigit() for ln in lines):
        return None
    nums = [int(x) for x in lines]
    return nums[1:] if nums[0] == len(nums) - 1 else None


def _iso_ns(ns):
    if not isinstance(ns, int) or ns <= 0:
        return None
    try:
        return iso(datetime.fromtimestamp(ns / 1e9, tz=timezone.utc))
    except (OverflowError, OSError, ValueError):
        return None


class _Run:
    __slots__ = ("seq", "tracked", "files", "last_poll", "root", "install_dir")

    def __init__(self, root, install_dir):
        self.seq, self.tracked, self.files, self.last_poll = 0, {}, {}, None
        self.root, self.install_dir = root, install_dir


class SandboxiePlusBackend(DetectionOnlyBackend):
    id = "sandboxie_plus"
    name = "Sandboxie-Plus"
    isolation_model = "shared_kernel"
    supports_execution = True
    single_instance = True
    readiness_cache_s = 3.0
    setup_steps = ("start_services", "prepare_box")
    collector_name = "sentinel-sandboxie-poller"
    collector_version = "1"

    def __init__(self, probe=None, *, runner=None, procs=None, files=None, data_dir=None, staging_root=None, sleep=time.sleep,
                 monotonic=time.monotonic):
        super().__init__(probe)
        self.runner = runner or CommandRunner()
        self.procs = procs or ProcessInfo()
        self.files = files or HostFiles()
        self.data_dir = data_dir
        base = data_dir or self.probe.env("ProgramData") or r"C:\ProgramData"
        self.staging_root = staging_root or ntpath.join(base, "sandbox" if data_dir else "SentinelSandbox", "staging")
        self._sleep, self._mono = sleep, monotonic
        self._cache, self._cache_lock = None, threading.RLock()
        self._runs, self._runs_lock = {}, threading.RLock()

    # ------------------------------------------------------------------ detection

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
                return ntpath.dirname(s[:i + 4]), "registry:service"
        for env in ("ProgramW6432", "ProgramFiles"):
            base = p.env(env)
            if base:
                d = ntpath.join(base, "Sandboxie-Plus")
                if p.is_file(ntpath.join(d, "SbieSvc.exe")):
                    return d, "default_location"
        return None, None

    def _detect(self):
        p = self.probe
        d, how = self._install_dir()
        svc_exe = ntpath.join(d, "SbieSvc.exe") if d else None
        drv_sys = ntpath.join(d, "SbieDrv.sys") if d else None
        has_svc = bool(svc_exe and p.is_file(svc_exe))
        has_drv = bool(drv_sys and p.is_file(drv_sys))
        version, vsrc = (file_version(p, svc_exe), "file_version:SbieSvc.exe") if has_svc else (None, None)
        if not version:
            dv = p.reg_value(SBIE_UNINSTALL, "DisplayVersion")
            version, vsrc = (dv, "registry:DisplayVersion") if isinstance(dv, str) and dv.strip() else (None, None)
        start_exe = ntpath.join(d, "Start.exe") if d else None
        ini_exe = ntpath.join(d, "SbieIni.exe") if d else None
        return {"installed": has_svc and has_drv, "dir": d, "how": how, "version": version, "vsrc": vsrc,
                "svc_reg": p.reg_value(SBIE_SERVICE, "ImagePath"), "drv_reg": p.reg_value(SBIE_DRIVER, "ImagePath"),
                "start_exe": start_exe, "ini_exe": ini_exe,
                "tools": bool(start_exe and ini_exe and p.is_file(start_exe) and p.is_file(ini_exe))}

    def _sc(self):
        root = self.probe.env("SystemRoot") or self.probe.env("windir")
        return ntpath.join(root, "System32", "sc.exe") if root else None

    def _service_state(self, name):
        return self.procs.service_state(name)  # service control manager, read-only; no process is created

    def _engine(self):
        drv, svc = self._service_state(DRIVER_NAME), self._service_state(SERVICE_NAME)
        return {"driver": drv, "service": svc, "running": drv == "running" and svc == "running"}

    # ------------------------------------------------------------------ box configuration read-back

    def _q(self, ini, *args):
        r = self.runner.run([ini, *args], timeout=15)
        if not r.ok:
            raise BackendError("Sandboxie did not answer a configuration query")
        return [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]

    def _read_box(self, ini):
        names = self._q(ini, "query", BOX, "*")
        values = {n.lower(): self._q(ini, "query", BOX, n) for n in names}
        global_names = {n.lower() for n in self._q(ini, "query", "GlobalSettings", "*")}
        forbidden = {}
        for n in MAPPING_SETTINGS:
            if n.lower() in values or n.lower() in global_names:
                vals = values.get(n.lower()) or self._q(ini, "query", BOX, n)
                if vals:
                    forbidden[n] = vals
        wfp = self._q(ini, "query", "GlobalSettings", "NetworkEnableWFP")
        root = self._q(ini, "queryex", BOX, "FileRootPath")
        root = re.sub(r"^\\\?\?\\", "", root[0]) if root else None  # NT form -> DOS form
        return {"exists": bool(names), "names": names, "values": values, "forbidden": forbidden,
                "wfp": (wfp[0].lower() if wfp else None), "file_root": root}

    def _verify(self, read):
        """Compare the read-back configuration with ``box_spec``. Returns ``{category: [problem, ...]}``."""
        spec = box_spec(self.data_dir)
        bad = {k: [] for k in ("box", "network", "secrets", "privilege", "mappings", "limits")}
        if not read["exists"]:
            return {k: [f"the box {BOX} does not exist yet"] for k in bad}, spec
        vals = read["values"]

        def exact(key, cat, what):
            if _norm(vals.get(key.lower(), [])) != _norm(spec[key]):
                bad[cat].append(f"{what} is not set as expected")

        exact("Enabled", "box", "the box 'enabled' flag")
        exact("ConfigLevel", "box", "the box configuration level")
        exact("FileRootPath", "box", "the box storage location")
        exact("DropAdminRights", "privilege", "dropping administrator rights")
        exact("BlockNetworkFiles", "network", "blocking network files")
        exact("AllowNetworkAccess", "network", "the network access gate")
        exact("NetworkAccess", "network", "the network block rule")
        for key, what in (("ProcessLimit", "the program-count limit"), ("ProcessMemoryLimit", "the per-program memory limit"),
                          ("TotalMemoryLimit", "the total memory limit")):
            exact(key, "limits", what)
        closed = _norm(vals.get("closedfilepath", []))
        if not _norm(NETWORK_DEVICE_PATHS) <= closed:
            bad["network"].append("network devices are not all closed")
        want_secrets = _norm(p for p in spec["ClosedFilePath"] if p not in NETWORK_DEVICE_PATHS)
        if not want_secrets <= closed:
            bad["secrets"].append(f"{len(want_secrets - closed)} personal or credential folder(s) are not closed to the box")
        unexpected = [n for n in read["names"] if n.lower() not in {k.lower() for k in spec}]
        if unexpected:
            bad["mappings"].append("the box has extra settings: " + ", ".join(sorted(unexpected)[:6]))
        for n, v in read["forbidden"].items():
            bad["mappings"].append(f"{n} opens host locations ({len(v)} entr{'y' if len(v) == 1 else 'ies'})")
        return bad, spec

    # ------------------------------------------------------------------ cached live state

    def invalidate(self):
        with self._cache_lock:
            self._cache = None

    def _state(self, fresh=False):
        with self._cache_lock:
            now = self._mono()
            if self._cache and not fresh and now - self._cache["t"] < CACHE_TTL_S:
                return self._cache
            det = self._detect()
            st = {"t": now, "det": det, "engine": None, "read": None, "problems": None, "read_error": None}
            if det["installed"]:
                st["engine"] = self._engine()
                if st["engine"]["running"] and det["tools"]:
                    try:
                        st["read"] = self._read_box(det["ini_exe"])
                        st["problems"], _ = self._verify(st["read"])
                    except BackendError as e:
                        st["read_error"] = str(e)
            self._cache = st
            return st

    def _box_ready(self, st):
        return bool(st["problems"] is not None and not any(st["problems"].values()))

    def _problem_text(self, st, *cats):
        probs = [p for c in cats for p in st["problems"][c]]
        return "; ".join(probs)

    # ------------------------------------------------------------------ interface: inspection

    def inspect(self):
        st = self._state()
        det, eng = st["det"], st["engine"]
        checks = [
            check("installed", "pass" if det["installed"] else "fail",
                  "SbieSvc.exe and SbieDrv.sys found" if det["installed"] else "Sandboxie-Plus core files not found"),
            check("service_registered", "pass" if det["svc_reg"] else ("fail" if det["installed"] else "unknown"),
                  "SbieSvc service key present" if det["svc_reg"] else "SbieSvc service key not found"),
            check("driver_registered", "pass" if det["drv_reg"] else ("fail" if det["installed"] else "unknown"),
                  "SbieDrv driver key present" if det["drv_reg"] else "SbieDrv driver key not found"),
            check("version_known", "pass" if det["version"] else "unknown",
                  f"{det['version']} ({det['vsrc']})" if det["version"] else "version not determined"),
        ]
        if det["installed"]:
            checks.append(check("engine_running", "pass" if eng and eng["running"] else "fail",
                                f"driver {eng['driver'] or 'unknown'}, service {eng['service'] or 'unknown'}"))
            if st["problems"] is not None:
                ready = self._box_ready(st)
                checks.append(check("box_ready", "pass" if ready else "fail",
                                    f"box {BOX} read back and matches" if ready else self._problem_text(st, *st["problems"])))
            else:
                checks.append(check("box_ready", "unknown", "the box can only be read while the engine is running"))
        return {"installed": det["installed"], "version": det["version"], "checks": checks,
                "limitations": list(SANDBOXIE_LIMITATIONS),
                "details": {"install_dir_source": det["how"], "version_source": det["vsrc"], "box": BOX,
                            "engine": ({"driver": eng["driver"], "service": eng["service"]} if eng else None),
                            "elevated": self.procs.is_elevated()}}

    def readiness(self):
        st = self._state()
        det, eng = st["det"], st["engine"]
        S, F = safety.step, safety.fix
        steps = []
        if not det["installed"]:
            return [S("installed", "Sandboxie-Plus is installed", "fail", "Sandboxie-Plus is not installed on this PC.",
                      F("install_sandboxie", "Get Sandboxie-Plus"))]
        if not det["tools"]:
            return [S("installed", "Sandboxie-Plus is installed", "fail",
                      "Sandboxie-Plus is installed but Start.exe or SbieIni.exe is missing; reinstall Sandboxie-Plus.",
                      F("install_sandboxie", "Get Sandboxie-Plus"))]
        steps.append(S("installed", "Sandboxie-Plus is installed", "pass",
                       "Sandboxie-Plus " + (f"{det['version']} " if det["version"] else "") + "was found."))
        if eng["running"]:
            steps.append(S("engine_running", "The engine is running", "pass", "The Sandboxie driver and service are running."))
        else:
            unknown = eng["driver"] is None or eng["service"] is None
            steps.append(S("engine_running", "The engine is running", "unknown" if unknown else "fail",
                           f"The Sandboxie engine is not running (driver: {eng['driver'] or 'unknown'}, service: "
                           f"{eng['service'] or 'unknown'}). Starting it needs administrator rights.",
                           F("start_services", "Start engine", True)))
            steps.append(S("box_ready", "The safe box is ready", "unknown", "The box can only be checked once the engine is running."))
            return steps
        if st["problems"] is None:
            steps.append(S("box_ready", "The safe box is ready", "unknown",
                           f"The box could not be read back ({st['read_error'] or 'no answer'}).", F("prepare_box", "Prepare safe box", True)))
        elif self._box_ready(st):
            steps.append(S("box_ready", "The safe box is ready", "pass",
                           f"The box {BOX} exists and its settings were read back from Sandboxie: network off, administrator "
                           "rights dropped, personal folders closed, resource limits set."))
        else:
            steps.append(S("box_ready", "The safe box is ready", "fail",
                           "The safe box is missing or its settings are not the locked-down ones: " +
                           self._problem_text(st, *st["problems"]) + ".", F("prepare_box", "Prepare safe box", True)))
        return steps

    def config_snapshot(self):
        st = self._state()
        read = st["read"]
        return {"backend": self.id, "installed": st["det"]["installed"], "version": st["det"]["version"], "box": BOX,
                "network": safety.NETWORK_POLICY, "engine_running": bool(st["engine"] and st["engine"]["running"]),
                "box_ready": self._box_ready(st),
                "box_config": digest({"names": sorted(read["values"]), "values": {k: sorted(v) for k, v in read["values"].items()},
                                      "forbidden": read["forbidden"], "file_root": read["file_root"]}) if read else None}

    def containment_checks(self, artifact):
        st = self._state()
        det, eng, bad = st["det"], st["engine"], st["problems"]
        F = safety.fix
        out = {}
        if not det["installed"]:
            out["backend_health"] = ("fail", "Sandboxie-Plus is not installed", F("install_sandboxie", "Get Sandboxie-Plus"))
        elif not det["tools"]:
            out["backend_health"] = ("fail", "Start.exe or SbieIni.exe is missing from the Sandboxie-Plus folder",
                                     F("install_sandboxie", "Get Sandboxie-Plus"))
        elif not eng["running"]:
            out["backend_health"] = ("fail", f"the Sandboxie engine is not running (driver: {eng['driver'] or 'unknown'}, "
                                             f"service: {eng['service'] or 'unknown'})", F("start_services", "Start engine", True))
        else:
            out["backend_health"] = ("pass", "Sandboxie-Plus is installed and its driver and service are running")
        if bad is None:
            why = ("the Sandboxie engine is not running, so the box cannot be checked" if det["installed"] and eng and not eng["running"]
                   else f"the box configuration could not be read ({st['read_error'] or 'Sandboxie is not available'})")
            fx = F("start_services", "Start engine", True) if eng and not eng["running"] else F("prepare_box", "Prepare safe box", True)
            for cid in ("dedicated_session", "network_denial", "host_secrets_isolation", "least_privilege", "host_mappings",
                        "resource_limits"):
                out[cid] = ("unknown", why, fx if det["installed"] else None)
        else:
            fx = F("prepare_box", "Prepare safe box", True)

            def verdict(cats, ok_text, fixable=True):
                text = self._problem_text(st, *cats)
                return ("pass", ok_text) if not text else ("fail", text, fx if fixable else None)

            out["dedicated_session"] = verdict(("box",), f"the dedicated box {BOX} exists and is enabled")
            out["network_denial"] = verdict(("network",), "network is blocked: network devices are closed and a block-all rule "
                                                          "is set (read back from Sandboxie)")
            out["host_secrets_isolation"] = verdict(
                ("secrets",), "personal-data and credential folders are closed to the box; other host files stay readable")
            elevated = self.procs.is_elevated()
            out["least_privilege"] = verdict(
                ("privilege",), "administrator rights are dropped inside the box" +
                (" (Sentinel itself runs as administrator; the sample does not)" if elevated else ""))
            glob_only = [n for n in st["read"]["forbidden"] if n.lower() not in st["read"]["values"]]
            out["host_mappings"] = verdict(("mappings",), "no host folders, registry keys or objects are opened to the box",
                                           fixable=not glob_only)
            out["resource_limits"] = verdict(("limits",), f"at most {PROCESS_LIMIT} programs and "
                                                          f"{TOTAL_MEMORY_LIMIT >> 30} GiB of memory; the run is also time-limited")
        out["collector_readiness"] = (
            ("pass", "Sentinel can list the box's programs and watch the box's files. Registry, network and module activity "
                     "are not observed.") if det["tools"] and getattr(self.procs, "available", True)
            else ("fail", "Sentinel cannot list the box's programs (Start.exe missing)"))
        return out

    def coverage(self):
        return {"process": "partial", "file": "partial", "registry": "none", "network": "none", "module": "none",
                "enforcement": "none"}

    # ------------------------------------------------------------------ setup (user click + approval)

    def setup_preview(self, step):
        if step == "start_services":
            return {"summary": "Start the Sandboxie driver (SbieDrv) and service (SbieSvc).",
                    "commands": [f"sc.exe start {DRIVER_NAME}", f"sc.exe start {SERVICE_NAME}"], "needs_admin": True,
                    "touches": "only the Windows services SbieDrv and SbieSvc"}
        if step == "prepare_box":
            return {"summary": f"Create or reset the dedicated box {BOX} with locked-down settings, then read them back.",
                    "box": BOX, "needs_admin": True, "touches": f"only the [{BOX}] section of Sandboxie.ini",
                    "settings": [{"name": k, "values": v} for k, v in box_spec(self.data_dir).items()]}
        raise BackendError("unknown setup step")

    def _wait(self, predicate, timeout, interval=0.5):
        end = self._mono() + timeout
        while True:
            if predicate():
                return True
            if self._mono() >= end:
                return False
            self._sleep(interval)

    def setup(self, step):
        self.setup_preview(step)  # validates the step name
        self.invalidate()
        det = self._detect()
        if not det["installed"] or not det["tools"]:
            return {"ok": False, "needs_admin": False, "message": "Sandboxie-Plus is not installed (or Start.exe/SbieIni.exe is missing)."}
        sc = self._sc()
        if step == "start_services":
            if not sc:
                return {"ok": False, "needs_admin": False, "message": "Cannot find the Windows service tool (SystemRoot is unknown)."}
            for name in (DRIVER_NAME, SERVICE_NAME):
                if self._service_state(name) == "running":
                    continue
                r = self.runner.run([sc, "start", name], timeout=60)
                if not r.ok and self._service_state(name) != "running":
                    denied = r.returncode == 5 or "access is denied" in (r.stdout + r.stderr).lower()
                    self.invalidate()
                    return {"ok": False, "needs_admin": denied, "message": (
                        f"Windows refused to start {name}: administrator rights are required. Restart Sentinel as "
                        "administrator, or open Sandboxie-Plus from the Start menu and start its engine there."
                        if denied else f"Windows could not start {name} (sc.exe exit code {r.returncode}).")}
                if not self._wait(lambda n=name: self._service_state(n) == "running", 20):
                    self.invalidate()
                    return {"ok": False, "needs_admin": False, "message": f"{name} did not reach the running state in time."}
            self.invalidate()
            return {"ok": True, "needs_admin": False, "message": "The Sandboxie engine is running."}
        # prepare_box
        if not self._engine()["running"]:
            return {"ok": False, "needs_admin": False, "message": "Start the Sandboxie engine first."}
        ini = det["ini_exe"]
        # exit codes of SbieIni are not reliable (many failures return 0): the read-back below is the real check

        def sbie(*args):
            r = self.runner.run([ini, *args], timeout=30)
            if r.returncode == 2:
                raise BackendError("Sandboxie is protected by a configuration password; Sentinel cannot change it.")
            return r


        try:
            if self._q(ini, "query", BOX, "*"):
                sbie("set", BOX, "*", "")  # reset ONLY our own box section
            for key, values in box_spec(self.data_dir).items():
                for i, v in enumerate(values):
                    sbie("set" if i == 0 else "append", BOX, key, v)
        except BackendError as e:
            self.invalidate()
            return {"ok": False, "needs_admin": False, "message": str(e)}
        self.invalidate()
        st = self._state(fresh=True)
        if st["problems"] is not None and self._box_ready(st):
            return {"ok": True, "needs_admin": False, "message": f"The box {BOX} is ready: its settings were written and read back."}
        why = self._problem_text(st, *st["problems"]) if st["problems"] else (st["read_error"] or "the box could not be read back")
        hint = "" if self.procs.is_elevated() else " Editing Sandboxie's configuration usually needs administrator rights; restart Sentinel as administrator and try again."
        return {"ok": False, "needs_admin": not self.procs.is_elevated(),
                "message": f"The box settings did not match after writing them ({why}).{hint}"}

    # ------------------------------------------------------------------ instance lifecycle

    @staticmethod
    def _ref(ref):
        if not isinstance(ref, dict) or ref.get("box") != BOX or not SESSION_ID.match(str(ref.get("session_id", ""))):
            raise BackendError("this sandbox reference does not belong to the Sentinel box")
        return ref["session_id"]

    def prepare(self, session):
        sid = session["session_id"]
        if not SESSION_ID.match(str(sid)):
            raise BackendError("invalid session id")
        return {"instance": f"{BOX}/{sid}", "box": BOX, "session_id": sid}

    def _tools(self):
        det = self._detect()
        if not det["installed"] or not det["tools"]:
            raise BackendError("Sandboxie-Plus (Start.exe) is not available")
        return det

    def _staging_dir(self, sid):
        d = ntpath.join(self.staging_root, sid)
        if not ntpath.normcase(ntpath.normpath(d)).startswith(ntpath.normcase(ntpath.normpath(self.staging_root)) + "\\"):
            raise BackendError("staging path escaped its root")
        return d

    def _file_root(self, read=None):
        if read and read.get("file_root"):
            return read["file_root"]
        drive = self.probe.env("SystemDrive") or "C:"
        user = self.probe.env("USERNAME") or "user"
        return ntpath.join(drive + "\\", "Sandbox", user, BOX)

    def _launch_env(self):
        env = {}
        for k in LAUNCH_ENV_KEYS:
            v = self.probe.env(k)
            if v:
                env[k] = v
        return env

    def _pids(self, det):
        """PIDs of programs in the box, ``[]`` when the engine is down (nothing can run), ``None`` if unreadable."""
        r = self.runner.run([det["start_exe"], f"/box:{BOX}", "/listpids"], timeout=15)
        if r.ok:
            return parse_pids(r.stdout)
        eng = self._engine()
        return [] if eng["driver"] in ("stopped", "missing") else None

    def _terminate(self, det, tracked=()):
        """Terminate every program in the box (this box only) and confirm; raises ``BackendError`` if not confirmed."""
        for _ in range(3):
            self.runner.run([det["start_exe"], f"/box:{BOX}", "/terminate"], timeout=20)
            if self._wait(lambda: self._pids(det) == [], 6):
                alive = [p for p in tracked if self._alive(p)]
                if not alive:
                    return
        raise BackendError("Sentinel could not confirm that every program in the box stopped")

    def _alive(self, tracked):
        info = self.procs.info(tracked["pid"])
        return bool(info) and (not tracked.get("created_at") or info.get("created_at") == tracked.get("created_at"))

    def _delete_contents(self, det, root):
        self.runner.run([det["start_exe"], f"/box:{BOX}", "delete_sandbox_silent"], timeout=60)
        if not self._wait(lambda: not self.files.exists(root) or self.files.is_empty(root), 30):
            raise BackendError("Sandboxie did not finish deleting the box contents")

    def _stage(self, sid, artifact, read_verified):
        data = read_verified(int(artifact["size"]))
        name = STAGE_NAME.sub("_", ntpath.basename(str(artifact.get("display_name") or "sample")))[:80].strip(". ") or "sample"
        if RESERVED_STAGE.match(name):
            name = "_" + name
        path = ntpath.join(self._staging_dir(sid), name)
        self.files.write_file(path, data)
        return path

    def _snapshot(self, root):
        out, truncated = {}, False
        for sub in ("drive", "user", "share"):
            snap, cut = self.files.snapshot(ntpath.join(root, sub))
            out.update({f"{sub}\\{k}": v for k, v in snap.items()})
            truncated = truncated or cut
        return out, truncated

    def start(self, sandbox_ref, artifact, session, read_verified):
        sid = self._ref(sandbox_ref)
        self.invalidate()
        det = self._tools()
        st = self._state(fresh=True)
        if not (st["engine"] and st["engine"]["running"] and self._box_ready(st)):
            raise BackendError("the Sandboxie engine or the safe box is not ready")
        root = self._file_root(st["read"])
        self._terminate(det)
        self._delete_contents(det, root)
        staged = self._stage(sid, artifact, read_verified)
        run = _Run(root, det["dir"])
        run.files, _ = self._snapshot(root)
        run.last_poll = self._mono()
        with self._runs_lock:
            self._runs[sid] = run
        r = self.runner.run([det["start_exe"], f"/box:{BOX}", "/silent", "/hide_window", staged], timeout=30,
                            cwd=self._staging_dir(sid), env=self._launch_env())
        if not r.ok:
            raise BackendError(f"Sandboxie's Start.exe could not launch the file (exit code {r.returncode})")
        return {"staged": staged}

    def status(self, sandbox_ref):
        sid = self._ref(sandbox_ref)
        det = self._detect()
        if not det["installed"] or not det["tools"]:
            return "unknown"
        pids = self._pids(det)
        if pids is None:
            return "unknown"
        if pids:
            return "running"
        with self._runs_lock:
            if sid in self._runs:
                return "stopped"
        root = self._file_root()
        return "stopped" if self.files.exists(root) and not self.files.is_empty(root) else "absent"

    def stop(self, sandbox_ref):
        sid = self._ref(sandbox_ref)
        det = self._tools()
        with self._runs_lock:
            run = self._runs.get(sid)
        self._terminate(det, tuple(run.tracked.values()) if run else ())
        if run:
            run.last_poll = None  # the poll right after a stop must not be throttled: it records the exits and last file changes
        return {"instance": sandbox_ref["instance"], "stopped": True}

    def cleanup(self, sandbox_ref, preserve_events):
        sid = self._ref(sandbox_ref)
        det = self._tools()
        with self._runs_lock:
            run = self._runs.get(sid)
        self._terminate(det, tuple(run.tracked.values()) if run else ())
        root = run.root if run else self._file_root(self._state()["read"])
        self._delete_contents(det, root)
        if not self.files.remove_tree(self._staging_dir(sid)):
            raise BackendError("the staged copy of the sample could not be removed")
        with self._runs_lock:
            self._runs.pop(sid, None)
        return {"removed": [f"box {BOX} contents", "staged sample copy"]}

    # ------------------------------------------------------------------ telemetry

    def _real_path(self, rel):
        """Map a path inside the box container back to the host path the program believed it was using."""
        parts = rel.split("\\")
        sub = parts[0].lower()
        env = self.probe.env
        try:
            if sub == "drive":
                vol = parts[1]
                letter = vol.split("~")[0]
                head = f"{letter.upper()}:" if re.fullmatch(r"[A-Za-z]", letter) else f"[volume {vol}]"
                return "\\".join([head] + parts[2:]) if len(parts) > 2 else head + "\\"
            if sub == "user":
                base = {"current": env("USERPROFILE") or r"C:\Users\<current user>", "all": env("ProgramData") or r"C:\ProgramData",
                        "public": env("PUBLIC") or r"C:\Users\Public"}.get(parts[1].lower())
                return "\\".join([base or f"[user {parts[1]}]"] + parts[2:])
            if sub == "share":
                return "\\\\" + "\\".join(parts[1:])
        except IndexError:
            pass
        return rel

    def _poll_processes(self, run, det, events):
        pids = self._pids(det)
        if pids is None:
            return False
        current = set(pids)
        for pid in sorted(current):
            if pid in run.tracked:
                continue
            info = self.procs.info(pid)
            image = (info or {}).get("image") or ""
            if info and run.install_dir and ntpath.normcase(image).startswith(ntpath.normcase(run.install_dir) + "\\") \
                    and ntpath.basename(image).lower() in HELPER_IMAGES:
                run.tracked[pid] = {"pid": pid, "created_at": info.get("created_at"), "helper": True}
                continue  # Sandboxie's own helper: not the sample's behavior
            run.tracked[pid] = {"pid": pid, "created_at": (info or {}).get("created_at"), "image": image, "helper": False}
            if info:
                events.append({"kind": "process.start", "status": "successful", "at": info.get("created_at"),
                               "process": {"pid": pid, "parent_pid": info.get("parent_pid"), "image": image,
                                           "created_at": info.get("created_at")}, "target": {"image": image}})
            else:
                events.append({"kind": "process.start", "status": "missing", "process": {"pid": pid}, "target": {},
                               "detail": "a program started in the box but exited before Sentinel could read its details"})
        for pid in [p for p in run.tracked if p not in current]:
            t = run.tracked.pop(pid)
            if not t.get("helper"):
                events.append({"kind": "process.exit", "status": "successful", "process": {"pid": pid, "image": t.get("image")},
                               "target": {"image": t.get("image")}, "detail": "no longer running in the box (exit time not observed)"})
        return True

    def _poll_files(self, run, events):
        cur, truncated = self._snapshot(run.root)
        old, lost = run.files, 0
        for rel in sorted(cur):
            size, mtime, birth = cur[rel]
            prev = old.get(rel)
            if prev is None:
                kind, at = "file.create", _iso_ns(birth)
            elif prev[0] != size or prev[1] != mtime:
                kind, at = "file.write", _iso_ns(mtime)
            else:
                continue
            if len(events) >= MAX_EVENTS_PER_POLL:
                lost += 1
                continue
            events.append({"kind": kind, "status": "successful", "at": at, "target": {"path": self._real_path(rel)},
                           "detail": f"{size} bytes, inside the sandbox"})
        for rel in sorted(set(old) - set(cur)):
            if len(events) >= MAX_EVENTS_PER_POLL:
                lost += 1
                continue
            events.append({"kind": "file.delete", "status": "successful", "target": {"path": self._real_path(rel)},
                           "detail": "removed from the sandbox container"})
        run.files = cur
        return truncated, lost

    def collect(self, sandbox_ref, cursor):
        sid = self._ref(sandbox_ref)
        with self._runs_lock:
            run = self._runs.get(sid)
        if run is None:
            return {"events": [], "cursor": cursor, "healthy": False, "lost": [],
                    "reason": "collector state for this session is not available (Sentinel restarted or the session never started)"}
        with self._runs_lock:
            now = self._mono()
            if run.last_poll is not None and now - run.last_poll < POLL_MIN_INTERVAL_S:
                return {"events": [], "cursor": run.seq, "healthy": True, "lost": []}
            run.last_poll = now
            det = self._detect()
            raw, lost = [], []
            if not det["installed"] or not det["tools"]:
                return {"events": [], "cursor": run.seq, "healthy": False, "lost": [], "reason": "Sandboxie-Plus is not available"}
            ok = self._poll_processes(run, det, raw)
            truncated, over = self._poll_files(run, raw)
            if truncated:
                lost.append({"category": "file", "reason": f"the box has more than {MAX_SNAPSHOT_ENTRIES} files; the rest are not diffed"})
            if over:
                lost.append({"category": "file", "count": over, "reason": "too many file changes in one poll"})
            for ev in raw:
                run.seq += 1
                ev["seq"] = run.seq
            return {"events": raw, "cursor": run.seq, "healthy": ok, "lost": lost,
                    "reason": None if ok else "Start.exe could not list the box's programs"}
