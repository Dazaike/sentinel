"""Bounded subprocess execution for the parsing worker, the signature check and optional tools.

Fixed argument arrays only (every element a ``str``), ``shell=False``, no console window, below-normal priority,
stdin fed from memory (or closed), capped stdout/stderr, wall-clock timeout, cooperative cancellation and, on
Windows, a kill-on-close job object (created suspended, assigned, then resumed) with optional per-process memory,
single-process and UI restrictions. Never pass an analyzed file as ``argv[0]``.
"""
import ctypes
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Optional

IS_WINDOWS = os.name == "nt"
CREATE_NO_WINDOW = 0x08000000
BELOW_NORMAL_PRIORITY_CLASS = 0x00004000
CREATE_SUSPENDED = 0x00000004

WORKER_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "worker.py")


def worker_argv():
    """Fixed command line of the isolated parser: isolated mode, no site, no bytecode writes, absolute script path.

    (``-m sentinel.staticanalysis.worker`` cannot be used: ``-I`` removes the working directory and PYTHONPATH from
    ``sys.path``, so the package would not be importable.)
    """
    return [sys.executable, "-I", "-S", "-B", WORKER_PATH]


ENV_KEYS = ("SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "PATHEXT", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
            "USERPROFILE", "LOCALAPPDATA", "APPDATA", "PROGRAMDATA", "PSMODULEPATH", "USERNAME")


def child_env(temp_dir=None):
    """Minimal environment for child processes: no API keys or proxy settings leak through; PATH is the system dir."""
    env = {k: v for k, v in os.environ.items() if k.upper() in ENV_KEYS}
    root = os.environ.get("SYSTEMROOT") or os.environ.get("SystemRoot") or r"C:\Windows"
    env["PATH"] = os.pathsep.join([os.path.join(root, "System32"), root])
    if temp_dir:
        env["TEMP"] = env["TMP"] = temp_dir
    return env


@dataclass
class RunResult:
    returncode: Optional[int]
    stdout: bytes
    stderr: bytes
    timed_out: bool = False
    output_exceeded: bool = False
    duration_s: float = 0.0
    contained: bool = False
    containment_error: Optional[str] = None


if IS_WINDOWS:
    from ctypes import wintypes

    class _IoCounters(ctypes.Structure):
        _fields_ = [(n, ctypes.c_ulonglong) for n in ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                                                         "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class _BasicLimits(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD)]

    class _ExtendedLimits(ctypes.Structure):
        _fields_ = [("BasicLimitInformation", _BasicLimits), ("IoInfo", _IoCounters),
                    ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.CreateJobObjectW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR)
    _k32.CreateJobObjectW.restype = wintypes.HANDLE
    _k32.SetInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
    _k32.SetInformationJobObject.restype = wintypes.BOOL
    _k32.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    _k32.AssignProcessToJobObject.restype = wintypes.BOOL
    _k32.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
    _k32.TerminateJobObject.restype = wintypes.BOOL
    _k32.CloseHandle.argtypes = (wintypes.HANDLE,)
    _k32.CloseHandle.restype = wintypes.BOOL
    _ntdll = ctypes.WinDLL("ntdll")
    _ntdll.NtResumeProcess.argtypes = (wintypes.HANDLE,)
    _ntdll.NtResumeProcess.restype = ctypes.c_long

    JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
    JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    JOB_OBJECT_UILIMIT_ALL = 0x000000FF
    JobObjectBasicUIRestrictions = 4
    JobObjectExtendedLimitInformation = 9


class JobObject:
    """Windows job object: processes die with the handle; optional memory / process-count / UI limits."""

    def __init__(self, *, memory_mb=None, single_process=False, ui_restricted=False):
        if not IS_WINDOWS:
            raise OSError("job objects require Windows")
        self.handle = _k32.CreateJobObjectW(None, None)
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            info = _ExtendedLimits()
            flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
            if memory_mb:
                flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY
                info.ProcessMemoryLimit = int(memory_mb) * 1024 * 1024
            if single_process:
                flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                info.BasicLimitInformation.ActiveProcessLimit = 1
            info.BasicLimitInformation.LimitFlags = flags
            if not _k32.SetInformationJobObject(self.handle, JobObjectExtendedLimitInformation, ctypes.byref(info),
                                                ctypes.sizeof(info)):
                raise ctypes.WinError(ctypes.get_last_error())
            if ui_restricted:
                ui = wintypes.DWORD(JOB_OBJECT_UILIMIT_ALL)
                if not _k32.SetInformationJobObject(self.handle, JobObjectBasicUIRestrictions, ctypes.byref(ui),
                                                    ctypes.sizeof(ui)):
                    raise ctypes.WinError(ctypes.get_last_error())
        except BaseException:
            self.close()
            raise

    def assign(self, proc):
        if not _k32.AssignProcessToJobObject(self.handle, int(proc._handle)):
            raise ctypes.WinError(ctypes.get_last_error())

    def terminate(self):
        if self.handle:
            _k32.TerminateJobObject(self.handle, 1)

    def close(self):
        if self.handle:
            _k32.CloseHandle(self.handle)
            self.handle = None


def _resume(proc):
    status = _ntdll.NtResumeProcess(int(proc._handle))
    if status != 0:
        raise OSError(f"NtResumeProcess failed: 0x{status & 0xFFFFFFFF:08x}")


class _Capture(threading.Thread):
    """Drains a pipe: keeps the first ``cap`` bytes (head) or the last ``cap`` bytes (tail)."""

    def __init__(self, stream, cap, *, tail=False, on_exceed=None):
        super().__init__(daemon=True)
        self.stream, self.cap, self.tail, self.on_exceed = stream, cap, tail, on_exceed
        self.buf = bytearray()
        self.exceeded = False

    def run(self):
        try:
            while True:
                chunk = self.stream.read1(65536)
                if not chunk:
                    return
                self.buf += chunk
                if len(self.buf) > self.cap:
                    if self.tail:
                        del self.buf[:len(self.buf) - self.cap]
                    else:
                        del self.buf[self.cap:]
                        self.exceeded = True
                        if self.on_exceed:
                            self.on_exceed()
                        return
        except (OSError, ValueError):
            return


def run_bounded(argv, *, input_bytes=None, timeout_s=60.0, max_stdout=1 << 20, max_stderr=64 * 1024, cwd=None, env=None,
                memory_mb=None, single_process=False, ui_restricted=True, cancel_check=None):
    """Run ``argv`` under the limits above and return a ``RunResult``. ``cancel_check()`` is polled ~10x/s; whatever
    it raises (job cancellation/timeout) propagates after the process tree has been killed."""
    if not isinstance(argv, (list, tuple)) or not argv or not all(isinstance(a, str) for a in argv):
        raise TypeError("argv must be a non-empty list of strings")
    flags, job, cerr = 0, None, None
    if IS_WINDOWS:
        flags = CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS
        try:
            job = JobObject(memory_mb=memory_mb, single_process=single_process, ui_restricted=ui_restricted)
            flags |= CREATE_SUSPENDED
        except OSError as e:
            cerr = f"job object unavailable: {e}"
    start = time.monotonic()
    try:
        proc = subprocess.Popen(list(argv), stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False, cwd=cwd, env=env,
                                creationflags=flags, close_fds=True)
    except BaseException:
        if job:
            job.close()
        raise
    contained = False
    exceeded = threading.Event()
    out = _Capture(proc.stdout, max_stdout, on_exceed=exceeded.set)
    err = _Capture(proc.stderr, max_stderr, tail=True)
    writer = None
    timed_out = False

    def kill():
        if job:
            job.terminate()
        try:
            proc.kill()
        except OSError:
            pass

    try:
        if job:
            try:
                job.assign(proc)
                contained = True
            except OSError as e:
                cerr = f"job object assignment failed: {e}"
            _resume(proc)
        out.start()
        err.start()
        if input_bytes is not None:
            def feed():
                try:
                    for part in (input_bytes if isinstance(input_bytes, (list, tuple)) else (input_bytes,)):
                        mv = memoryview(part)
                        for i in range(0, len(mv), 1 << 20):
                            proc.stdin.write(mv[i:i + (1 << 20)])
                    proc.stdin.close()
                except (OSError, ValueError):
                    pass
            writer = threading.Thread(target=feed, daemon=True)
            writer.start()
        deadline = start + timeout_s
        while True:
            try:
                proc.wait(0.1)
                break
            except subprocess.TimeoutExpired:
                pass
            if exceeded.is_set():
                kill()
                break
            if time.monotonic() >= deadline:
                timed_out = True
                kill()
                break
            if cancel_check:
                try:
                    cancel_check()
                except BaseException:
                    kill()
                    raise
    finally:
        if proc.poll() is None:
            kill()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            pass
        if job:
            job.close()  # kill-on-close also ends any process the child started
        for t in (out, err, writer):
            if t is not None and t.is_alive():
                t.join(5)
        for s in (proc.stdin, proc.stdout, proc.stderr):
            try:
                if s:
                    s.close()
            except OSError:
                pass
    return RunResult(returncode=proc.returncode, stdout=bytes(out.buf), stderr=bytes(err.buf), timed_out=timed_out,
                     output_exceeded=out.exceeded, duration_s=round(time.monotonic() - start, 3), contained=contained,
                     containment_error=cerr)


def containment_feature():
    if not IS_WINDOWS:
        return {"available": False, "enabled": False, "reason": "Windows job objects are unavailable on this platform"}
    try:
        JobObject(memory_mb=64, single_process=True, ui_restricted=True).close()
    except OSError as e:
        return {"available": False, "enabled": False, "reason": f"job objects unavailable: {e}"}
    return {"available": True, "enabled": True,
            "reason": "parser worker runs in a kill-on-close job object (memory cap, single process, UI restrictions)"}
