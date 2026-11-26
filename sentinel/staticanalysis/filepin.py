"""Hold a file open for reading while denying other handles write, delete and rename access (Windows).

Path-based steps (optional tools, Authenticode) cannot be fed verified bytes on stdin, so the static service pins the
registered file with this handle, re-hashes it under the pin and only then lets the tools read the path: while the
handle is open no other handle can be opened for writing, deleting or renaming the file, so the bytes they read are the
registered bytes (QA-32, QA-33). Readers that allow read sharing (every analysis tool, ``Get-AuthenticodeSignature``)
are unaffected.
"""
import ctypes
import os

IS_WINDOWS = os.name == "nt"
GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
OPEN_EXISTING = 3
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000  # pin a link itself, never its target (identity checks then reject it)
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class PinUnsupported(OSError):
    """The platform has no share-mode locking (non-Windows development hosts)."""


def open_pinned(path):
    """Open ``path`` read-only with read sharing only; return a file descriptor that owns the handle.

    Raises ``FileNotFoundError`` when the file is gone, ``PermissionError`` (``winerror`` 32) when another handle
    already has write or delete access, and ``PinUnsupported`` off Windows. Close it with ``os.close``."""
    if not IS_WINDOWS:
        raise PinUnsupported("share-mode file locking is only available on Windows")
    import msvcrt
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create = k32.CreateFileW
    create.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
                       ctypes.c_uint32, ctypes.c_void_p]
    create.restype = ctypes.c_void_p
    handle = create(path, GENERIC_READ, FILE_SHARE_READ, None, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, None)
    if handle is None or handle == INVALID_HANDLE_VALUE:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDONLY)
    except OSError:
        k32.CloseHandle(ctypes.c_void_p(handle))
        raise
