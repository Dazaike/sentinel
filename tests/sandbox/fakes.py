"""Fakes for the Sandboxie-Plus backend: a command runner that simulates sc.exe / SbieIni.exe / Start.exe against an
in-memory model, an in-memory box/staging file tree and a fake process table. Nothing here starts a process, starts a
service or touches Sandboxie; every test of execution uses these.
"""
import ntpath

from sentinel.sandbox.host import RunResult
from sentinel.sandbox.sandboxie import BOX, SBIE_DRIVER, SBIE_SERVICE, SBIE_UNINSTALL, SandboxiePlusBackend, box_spec
from tests.sandbox.test_detection import SBIE_DIR, FakeProbe, pe_with_version

INI = ntpath.join(SBIE_DIR, "SbieIni.exe")
START = ntpath.join(SBIE_DIR, "Start.exe")
SC = "C:\\Windows\\System32\\sc.exe"
ROOT = "C:\\Sandbox\\tester\\SentinelLab"
DATA_DIR = "C:\\SentinelData"


class FakeTime:
    """Monotonic time that only moves when someone sleeps."""

    def __init__(self):
        self.t = 1000.0

    def mono(self):
        return self.t

    def sleep(self, s):
        self.t += s


class FakeRunner:
    """Simulates the three allowed tools. ``elevated`` decides whether service starts and Sandboxie.ini edits succeed (SbieIni
    reports success even when it changed nothing, like the real tool)."""

    def __init__(self, elevated=True):
        self.calls = []
        self.elevated = elevated
        self.states = {"SbieDrv": "stopped", "SbieSvc": "stopped"}
        self.config = {"GlobalSettings": {"Template": ["7zipShellEx"]}}
        self.pids = []
        self.launches = []
        self.launch_pid = 5000
        self.terminate_works = True
        self.listpids_output = None
        self.start_exit = 0
        self.root_files = None  # set by the test harness: the fake box container
        self.procs = None  # set by the test harness: the fake process table

    # ---- helpers
    def run_engine(self):
        self.states = {"SbieDrv": "running", "SbieSvc": "running"}

    def make_ready(self, data_dir=DATA_DIR):
        self.run_engine()
        self.config[BOX] = {k: list(v) for k, v in box_spec(data_dir).items()}

    def tools(self):
        return [c[0] for c in self.calls]

    def argv_of(self, tool):
        return [c for c in self.calls if ntpath.basename(c[0]).lower() == tool]

    # ---- the runner interface
    def run(self, argv, timeout=30, cwd=None, env=None):
        self.calls.append(list(argv))
        name = ntpath.basename(argv[0]).lower()
        if name == "sc.exe":
            return self._sc(argv)
        if name == "sbieini.exe":
            return self._ini(argv)
        if name == "start.exe":
            return self._start(argv, cwd, env)
        raise AssertionError(f"unexpected tool {argv[0]}")

    def _sc(self, argv):
        verb, svc = argv[1], argv[2]
        if verb == "query":
            code = {"stopped": 1, "start_pending": 2, "running": 4}[self.states[svc]]
            return RunResult(0, f"SERVICE_NAME: {svc}\n        TYPE               : 1  KERNEL_DRIVER\n"
                                f"        STATE              : {code}  {self.states[svc].upper()}\n")
        if verb == "start":
            if not self.elevated:
                return RunResult(5, "[SC] StartService FAILED 5:\n\nAccess is denied.\n")
            self.states[svc] = "running"
            return RunResult(0, "START_PENDING\n")
        raise AssertionError(argv)

    def _section(self, name):
        for k in self.config:
            if k.lower() == name.lower():
                return k
        return None

    def _ini(self, argv):
        verb = argv[1]
        if self.states["SbieSvc"] != "running":
            return RunResult(1, "", "service not running")
        if verb in ("query", "queryex"):
            sec, setting = argv[2], argv[3]
            key = self._section(sec)
            body = self.config.get(key, {}) if key else {}
            if setting == "*":
                return RunResult(0, "".join(f"{n}\n" for n in body))
            if verb == "queryex" and setting.lower() == "filerootpath" and key and "FileRootPath" in body:
                return RunResult(0, "\\??\\" + self.root + "\n")
            vals = next((v for n, v in body.items() if n.lower() == setting.lower()), None)
            if vals is None and key == BOX:  # fallback to direct GlobalSettings values
                vals = next((v for n, v in self.config.get("GlobalSettings", {}).items() if n.lower() == setting.lower()), [])
            return RunResult(0, "".join(f"{v}\n" for v in (vals or [])))
        sec, setting = argv[2], argv[3]
        value = argv[4] if len(argv) > 4 else None
        if not self.elevated:
            return RunResult(0)  # silently changes nothing
        key = self._section(sec) or sec
        if verb == "set" and setting == "*":
            self.config.pop(key, None)
        elif verb == "set":
            body = self.config.setdefault(key, {})
            for n in [n for n in body if n.lower() == setting.lower()]:
                del body[n]
            if value:
                body[setting] = [value]
        elif verb == "append":
            self.config.setdefault(key, {}).setdefault(setting, []).append(value)
        else:
            raise AssertionError(argv)
        return RunResult(0)

    @property
    def root(self):
        return ROOT

    def _start(self, argv, cwd, env):
        if argv[1] != f"/box:{BOX}":
            raise AssertionError(f"Start.exe must always be scoped to the Sentinel box: {argv}")
        rest = argv[2:]
        if rest == ["/listpids"]:
            if self.listpids_output is not None:
                return RunResult(0, self.listpids_output)
            return RunResult(0, "".join(f"{x}\n" for x in [len(self.pids)] + self.pids))
        if rest == ["/terminate"]:
            if self.terminate_works:
                for p in self.pids:
                    self.procs.table.pop(p, None)
                self.pids = []
            return RunResult(0)
        if rest == ["delete_sandbox_silent"]:
            if self.root_files is not None:
                self.root_files.clear_root(ROOT)
            return RunResult(0)
        # launch: /silent /hide_window <path>
        self.launches.append({"argv": list(argv), "cwd": cwd, "env": dict(env or {})})
        if self.start_exit == 0:
            self.launch_pid += 1
            self.pids.append(self.launch_pid)
        return RunResult(self.start_exit)


class FakeFiles:
    """Case-insensitive in-memory file tree for the box container and the staging folders."""

    def __init__(self):
        self.files = {}  # normcase path -> (size, mtime_ns, birth_ns, data|None)
        self.written = []
        self.removed = []
        self.fail_remove = False

    @staticmethod
    def _k(p):
        return ntpath.normcase(ntpath.normpath(p))

    def put(self, path, size=10, mtime_ns=1_800_000_000_000_000_000, birth_ns=None, data=None):
        self.files[self._k(path)] = (size, mtime_ns, birth_ns or mtime_ns, data, ntpath.normpath(path))

    def delete(self, path):
        self.files.pop(self._k(path), None)

    def clear_root(self, root):
        pre = self._k(root) + "\\"
        for k in [k for k in self.files if k.startswith(pre)]:
            del self.files[k]

    def exists(self, path):
        k = self._k(path)
        return k in self.files or any(f.startswith(k + "\\") for f in self.files)

    def is_empty(self, path):
        k = self._k(path) + "\\"
        return not any(f.startswith(k) for f in self.files)

    def snapshot(self, root, cap=None):
        cap = cap or getattr(self, "cap", 20000)
        pre = self._k(root) + "\\"
        out = {}
        for k, (size, mtime, birth, _, orig) in self.files.items():
            if k.startswith(pre):
                out[orig[len(pre):]] = (size, mtime, birth)
        if len(out) > cap:
            return dict(list(out.items())[:cap]), True
        return out, False

    def write_file(self, path, data):
        self.written.append(path)
        self.files[self._k(path)] = (len(data), 0, 0, data, ntpath.normpath(path))

    def remove_tree(self, path):
        self.removed.append(path)
        if self.fail_remove:
            return False
        self.clear_root(path)
        return True

    def data(self, path):
        return self.files[self._k(path)][3]


class FakeProcs:
    runner = None  # set by the harness: service states live in the fake runner

    def service_state(self, name):
        return self.runner.states[name]

    def __init__(self, elevated=False):
        self.table = {}
        self.elevated = elevated
        self.available = True

    def add(self, pid, image, parent=4, created="2026-01-01T00:00:01.000Z"):
        self.table[pid] = {"pid": pid, "parent_pid": parent, "image": image, "created_at": created}

    def info(self, pid):
        return dict(self.table[pid]) if pid in self.table else None

    def is_elevated(self):
        return self.elevated


class Env:
    """A Sandboxie-Plus backend wired to fakes, plus handles to every fake."""

    def __init__(self, elevated=True, ready=True, installed=True, data_dir=DATA_DIR):
        files = {ntpath.join(SBIE_DIR, "SbieSvc.exe"): pe_with_version(5, 70, 12, 0),
                 ntpath.join(SBIE_DIR, "SbieDrv.sys"): b"MZ driver fixture", START: b"MZ", INI: b"MZ"} if installed else {}
        self.probe = FakeProbe(files=files, env={
            "SystemRoot": "C:\\Windows", "SystemDrive": "C:", "USERNAME": "tester", "USERPROFILE": "C:\\Users\\tester",
            "ProgramData": "C:\\ProgramData", "PUBLIC": "C:\\Users\\Public", "PATH": "C:\\Windows",
            "SENTINEL_TOKEN": "secret-token", "OPENAI_API_KEY": "sk-secret"},
            reg={(SBIE_UNINSTALL, "InstallLocation"): SBIE_DIR, (SBIE_SERVICE, "ImagePath"): f'"{SBIE_DIR}\\SbieSvc.exe"',
                 (SBIE_DRIVER, "ImagePath"): f"\\??\\{SBIE_DIR}\\SbieDrv.sys"} if installed else {})
        self.runner = FakeRunner(elevated=elevated)
        self.files = FakeFiles()
        self.runner.root_files = self.files
        self.procs = FakeProcs()
        self.runner.procs = self.procs
        self.procs.runner = self.runner
        self.time = FakeTime()
        if ready:
            self.runner.make_ready(data_dir)
        self.backend = SandboxiePlusBackend(self.probe, runner=self.runner, procs=self.procs, files=self.files,
                                            data_dir=data_dir, sleep=self.time.sleep, monotonic=self.time.mono)

    def session_ref(self, sid="sbx_" + "a" * 28):
        return self.backend.prepare({"session_id": sid})
