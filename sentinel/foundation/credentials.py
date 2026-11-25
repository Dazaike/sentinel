"""Secrets protected with Windows DPAPI (current-user scope), stored only as ciphertext in SQLite.

Secret values are never returned by any API, never logged and never audited (only the credential name is).
When DPAPI is unavailable the ``foundation.credentials`` feature is off and ``set`` raises feature_unavailable.
"""
import ctypes
import sys

from .errors import FeatureUnavailable, ValidationFailed
from .util import iso, new_id

ENTROPY = b"sentinel.credentials.v1"
CRYPTPROTECT_UI_FORBIDDEN = 0x1


class DPAPIProtector:
    scheme = "dpapi-user"

    def __init__(self):
        if sys.platform != "win32":
            raise OSError("DPAPI requires Windows")
        from ctypes import wintypes

        class Blob(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

        self._Blob = Blob
        self._crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        for fn in (self._crypt32.CryptProtectData, self._crypt32.CryptUnprotectData):
            fn.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.POINTER(Blob), ctypes.c_void_p,
                           ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
            fn.restype = wintypes.BOOL
        self._kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        self._kernel32.LocalFree.restype = ctypes.c_void_p

    def _blob(self, data):
        buf = ctypes.create_string_buffer(data, len(data))
        return self._Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

    def _call(self, fn, data):
        inp, _keep = self._blob(data)
        ent, _keep2 = self._blob(ENTROPY)
        out = self._Blob()
        if not fn(ctypes.byref(inp), None, ctypes.byref(ent), None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out)):
            raise OSError(ctypes.get_last_error(), "DPAPI call failed")
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            self._kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))

    def protect(self, data: bytes) -> bytes:
        return self._call(self._crypt32.CryptProtectData, data)

    def unprotect(self, data: bytes) -> bytes:
        return self._call(self._crypt32.CryptUnprotectData, data)


def default_protector():
    """A working DPAPI protector, or ``(None, reason)`` when unavailable. Performs a local round-trip self-test."""
    try:
        p = DPAPIProtector()
        if p.unprotect(p.protect(b"self-test")) != b"self-test":
            return None, "DPAPI self-test failed"
        return p, None
    except (OSError, AttributeError) as e:
        return None, f"DPAPI unavailable ({type(e).__name__})"


class CredentialStore:
    NAME_PATTERN = r"^[a-z0-9][a-z0-9_.:-]{0,127}$"

    def __init__(self, db, clock, audit, protector=None, unavailable_reason=None):
        self.db, self.clock, self.audit = db, clock, audit
        self._p = protector
        self.reason = None if protector else (unavailable_reason or "no secure credential store")

    @property
    def available(self):
        return self._p is not None

    def feature(self):
        return {"available": self.available, "enabled": self.available,
                "reason": "Windows DPAPI (current user)" if self.available else self.reason}

    def _need(self):
        if not self._p:
            raise FeatureUnavailable("credentials", self.reason)

    def _check_name(self, name):
        import re
        if not isinstance(name, str) or not re.match(self.NAME_PATTERN, name):
            raise ValidationFailed("invalid credential name", [{"path": "$.name", "code": "pattern", "message": "invalid name"}])

    def set(self, name, secret, *, actor="user", request_id=None):
        self._need()
        self._check_name(name)
        if not isinstance(secret, str) or not secret or len(secret) > 8192:
            raise ValidationFailed("invalid secret", [{"path": "$.secret", "code": "length", "message": "1-8192 characters"}])
        ct = self._p.protect(secret.encode("utf-8"))
        now = iso(self.clock.now())
        with self.db.transaction() as conn:
            conn.execute("INSERT INTO credentials(id, name, scheme, ciphertext, created_at, updated_at) VALUES (?,?,?,?,?,?) "
                         "ON CONFLICT(name) DO UPDATE SET ciphertext=excluded.ciphertext, scheme=excluded.scheme, updated_at=excluded.updated_at",
                         (new_id("cred"), name, self._p.scheme, ct, now, now))
            self.audit.record("credential", "credential.set", actor=actor, target=name, request_id=request_id)

    def get(self, name):
        """Plaintext secret for in-process use by a provider (never return it over HTTP, never log it)."""
        self._need()
        row = self.db.query_one("SELECT ciphertext FROM credentials WHERE name = ?", (name,))
        if not row:
            return None
        return self._p.unprotect(bytes(row["ciphertext"])).decode("utf-8")

    def has(self, name):
        return self.db.scalar("SELECT 1 FROM credentials WHERE name = ?", (name,)) is not None

    def delete(self, name, *, actor="user", request_id=None):
        with self.db.transaction() as conn:
            n = conn.execute("DELETE FROM credentials WHERE name = ?", (name,)).rowcount
            if n:
                self.audit.record("credential", "credential.delete", actor=actor, target=name, request_id=request_id)
        return bool(n)

    def list(self):
        """Names and timestamps only."""
        return self.db.query("SELECT name, scheme, created_at, updated_at FROM credentials ORDER BY name")
