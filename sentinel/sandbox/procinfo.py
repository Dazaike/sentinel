"""Read-only host queries (Windows ctypes). The only module of the package that uses ctypes.

``info(pid)`` returns image path, parent PID and creation time of a process; ``service_state(name)`` the state of a Windows
service or driver from the service control manager; ``is_elevated()`` whether Sentinel runs as administrator. Nothing here
opens a process for anything but ``PROCESS_QUERY_LIMITED_INFORMATION``, opens a service for anything but
``SERVICE_QUERY_STATUS``, and nothing can terminate, inject into, start or modify anything.
"""
import os
from datetime import datetime, timedelta, timezone

from sentinel.foundation.util import iso

TH32CS_SNAPPROCESS = 0x2
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
INVALID_HANDLE = -1
SC_MANAGER_CONNECT = 0x1
SERVICE_QUERY_STATUS = 0x4
ERROR_SERVICE_DOES_NOT_EXIST = 1060
SERVICE_STATES = {1: "stopped", 2: "start_pending", 3: "stop_pending", 4: "running", 5: "continue_pending",
                  6: "pause_pending", 7: "paused"}
_EPOCH_1601 = datetime(1601, 1, 1, tzinfo=timezone.utc)

try:
    import ctypes
    from ctypes import wintypes
except ImportError:  # pragma: no cover
    ctypes = None


def _filetime_to_iso(ft):
    return iso(_EPOCH_1601 + timedelta(microseconds=ft // 10))


class ProcessInfo:
    def __init__(self):
        self._k32 = None
        if ctypes is not None and os.name == "nt":
            k = ctypes.WinDLL("kernel32", use_last_error=True)

            class PROCESSENTRY32W(ctypes.Structure):
                _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
                            ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wintypes.DWORD),
                            ("cntThreads", wintypes.DWORD), ("th32ParentProcessID", wintypes.DWORD),
                            ("pcPriClassBase", wintypes.LONG), ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]

            self._entry = PROCESSENTRY32W
            k.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
            k.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
            k.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
            k.Process32FirstW.restype = wintypes.BOOL
            k.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
            k.Process32NextW.restype = wintypes.BOOL
            k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k.OpenProcess.restype = wintypes.HANDLE
            k.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
            k.QueryFullProcessImageNameW.restype = wintypes.BOOL
            k.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
            k.GetProcessTimes.restype = wintypes.BOOL
            k.CloseHandle.argtypes = [wintypes.HANDLE]
            k.CloseHandle.restype = wintypes.BOOL
            self._k32 = k
            a = ctypes.WinDLL("advapi32", use_last_error=True)

            class SERVICE_STATUS(ctypes.Structure):
                _fields_ = [(n, wintypes.DWORD) for n in ("dwServiceType", "dwCurrentState", "dwControlsAccepted",
                                                           "dwWin32ExitCode", "dwServiceSpecificExitCode", "dwCheckPoint",
                                                           "dwWaitHint")]

            self._svc_status = SERVICE_STATUS
            a.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
            a.OpenSCManagerW.restype = wintypes.HANDLE
            a.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
            a.OpenServiceW.restype = wintypes.HANDLE
            a.QueryServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(SERVICE_STATUS)]
            a.QueryServiceStatus.restype = wintypes.BOOL
            a.CloseServiceHandle.argtypes = [wintypes.HANDLE]
            a.CloseServiceHandle.restype = wintypes.BOOL
            self._adv = a

    def _parent_and_name(self, pid):
        k = self._k32
        snap = k.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snap in (None, INVALID_HANDLE) or snap == ctypes.c_void_p(-1).value:
            return None, None
        try:
            e = self._entry()
            e.dwSize = ctypes.sizeof(e)
            ok = k.Process32FirstW(snap, ctypes.byref(e))
            while ok:
                if e.th32ProcessID == pid:
                    return e.th32ParentProcessID, e.szExeFile
                ok = k.Process32NextW(snap, ctypes.byref(e))
        finally:
            k.CloseHandle(snap)
        return None, None

    def service_state(self, name):
        """``"running"``/``"stopped"``/... for a service or driver, ``"missing"`` if it does not exist, ``None`` if unreadable."""
        if self._k32 is None or not isinstance(name, str) or not name.isalnum():
            return None
        a = self._adv
        scm = a.OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
        if not scm:
            return None
        try:
            svc = a.OpenServiceW(scm, name, SERVICE_QUERY_STATUS)
            if not svc:
                return "missing" if ctypes.get_last_error() == ERROR_SERVICE_DOES_NOT_EXIST else None
            try:
                st = self._svc_status()
                if not a.QueryServiceStatus(svc, ctypes.byref(st)):
                    return None
                return SERVICE_STATES.get(st.dwCurrentState, "unknown")
            finally:
                a.CloseServiceHandle(svc)
        finally:
            a.CloseServiceHandle(scm)

    def info(self, pid):
        """``{"pid", "parent_pid", "image", "created_at"}`` or ``None`` when the process does not exist / is unreadable."""
        if self._k32 is None or not isinstance(pid, int) or pid <= 0:
            return None
        k = self._k32
        parent, exe = self._parent_and_name(pid)
        if parent is None:
            return None
        image, created = exe, None
        h = k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if h:
            try:
                buf = ctypes.create_unicode_buffer(32768)
                size = wintypes.DWORD(len(buf))
                if k.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                    image = buf.value
                c, x, kt, ut = (wintypes.FILETIME() for _ in range(4))
                if k.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(x), ctypes.byref(kt), ctypes.byref(ut)):
                    created = _filetime_to_iso((c.dwHighDateTime << 32) | c.dwLowDateTime)
            finally:
                k.CloseHandle(h)
        return {"pid": pid, "parent_pid": parent, "image": image, "created_at": created}

    @property
    def available(self):
        return self._k32 is not None

    def is_elevated(self):
        if ctypes is None or os.name != "nt":
            return False
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (OSError, AttributeError):
            return False
