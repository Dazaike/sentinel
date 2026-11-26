"""Read-only host inspection used by sandbox backend detection.

Only three primitives exist: environment lookup, file existence / bounded byte reads, and read-only HKLM registry
value reads (``KEY_READ``). Nothing here starts a program, loads a library, writes a file or a registry key, or
queries the service control manager. Tests substitute a fake object with the same methods.
"""
import os
import struct

try:  # Windows only; other platforms report every registry value as unknown
    import winreg
except ImportError:  # pragma: no cover - exercised on non-Windows hosts only
    winreg = None

MAX_VERSION_READ = 64 * 1024 * 1024
_FIXED_SIG = b"\xbd\x04\xef\xfe"  # VS_FIXEDFILEINFO.dwSignature 0xFEEF04BD, little endian


class HostProbe:
    """Real read-only probe."""

    def env(self, name):
        v = os.environ.get(name)
        return v or None

    def is_file(self, path):
        try:
            return bool(path) and os.path.isfile(path)
        except (OSError, ValueError):
            return False

    def read_bytes(self, path, max_bytes):
        """Whole file if it is at most ``max_bytes`` long, else ``None``. Never executes or maps the file."""
        try:
            if os.path.getsize(path) > max_bytes:
                return None
            with open(path, "rb") as fh:
                return fh.read(max_bytes + 1)
        except (OSError, ValueError):
            return None

    def reg_value(self, subkey, name):
        """Read one HKEY_LOCAL_MACHINE value (64-bit view) read-only; ``None`` if absent or unreadable."""
        if winreg is None:
            return None
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                value, _ = winreg.QueryValueEx(k, name)
        except (OSError, ValueError):
            return None
        return value if isinstance(value, (str, int)) else None


def parse_file_version(data):
    """``"a.b.c.d"`` from the VS_FIXEDFILEINFO block embedded in a PE version resource, or ``None``.

    Pure byte parsing of file metadata; the file is never loaded or run."""
    if not data:
        return None
    start = 0
    while True:
        i = data.find(_FIXED_SIG, start)
        if i < 0 or i + 16 > len(data):
            return None
        _sig, struc, ms, ls = struct.unpack_from("<IIII", data, i)
        if struc == 0x00010000:
            return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
        start = i + 4


def file_version(probe, path):
    return parse_file_version(probe.read_bytes(path, MAX_VERSION_READ)) if probe.is_file(path) else None
