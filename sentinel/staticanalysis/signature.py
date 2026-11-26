"""Authenticode observation through Windows PowerShell ``Get-AuthenticodeSignature -LiteralPath``.

The command line is a fixed array: the bundled ``authenticode.ps1`` receives the file path base64-encoded as a single
argument, so the path is never interpolated into a command string and cannot be read as a parameter. The cmdlet
reads the file (WinVerifyTrust); nothing loads or runs it. ``SignatureObserver.runner`` is the test seam.
"""
import base64
import ctypes
import json
import os
import re

from sentinel.foundation.util import iso

from .peparse import sanitize
from .runner import IS_WINDOWS, child_env, run_bounded

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "authenticode.ps1")
STATUSES = ("valid", "invalid", "unsigned", "unverified", "error")
STATUS_MAP = {"Valid": "valid", "NotSigned": "unsigned", "HashMismatch": "invalid", "NotTrusted": "invalid",
              "UnknownError": "unverified", "NotSupportedFileFormat": "unverified", "Incompatible": "unverified"}
TYPES = {"Authenticode": "authenticode", "Catalog": "catalog", "None": "none"}
CN_RE = re.compile(r'(?:^|,\s*)CN=(?:"([^"]+)"|([^,]+))')
THUMB_RE = re.compile(r"^[0-9A-Fa-f]{40,64}$")
TS_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
TOOL = "Get-AuthenticodeSignature"

BASE_LIMITATIONS = [
    "A valid signature identifies who signed the file; it is not evidence that the file is safe.",
    "Revocation and chain checks depend on Windows trust settings and on network or cached revocation data; offline "
    "checks can report a signature as unverified or rely on stale revocation lists.",
]


def powershell_path():
    if not IS_WINDOWS:
        return None
    buf = ctypes.create_unicode_buffer(260)
    n = ctypes.windll.kernel32.GetSystemDirectoryW(buf, 260)
    system32 = buf.value if 0 < n < 260 else os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    return os.path.join(system32, "WindowsPowerShell", "v1.0", "powershell.exe")


def build_argv(path, exe=None):
    """Fixed argument array; the path is one base64 (UTF-8) argument."""
    b64 = base64.b64encode(path.encode("utf-8")).decode("ascii")
    return [exe or powershell_path() or "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", SCRIPT, "-PathB64", b64]


def _cn(subject):
    if not isinstance(subject, str) or not subject:
        return None
    m = CN_RE.search(subject)
    return sanitize((m.group(1) or m.group(2) if m else subject).strip(), 200)


def _cert(c):
    if not isinstance(c, dict):
        return None
    out = {"subject": sanitize(c.get("subject"), 400) if isinstance(c.get("subject"), str) else None,
           "issuer": sanitize(c.get("issuer"), 400) if isinstance(c.get("issuer"), str) else None,
           "thumbprint": c["thumbprint"].upper() if isinstance(c.get("thumbprint"), str) and THUMB_RE.match(c["thumbprint"]) else None}
    for k in ("not_before", "not_after"):
        v = c.get(k)
        out[k] = v if isinstance(v, str) and TS_RE.match(v) else None
    return out


class SignatureObserver:
    def __init__(self, clock, *, timeout_s=60.0):
        self.clock, self.timeout_s = clock, timeout_s
        self.exe = powershell_path()
        self.runner = self._run

    def _run(self, argv, timeout_s):
        return run_bounded(argv, timeout_s=timeout_s, max_stdout=64 * 1024, memory_mb=1024, ui_restricted=False, env=child_env())

    def feature(self):
        if not IS_WINDOWS:
            return {"available": False, "enabled": False, "reason": "Authenticode checks require Windows"}
        if not (self.exe and os.path.isfile(self.exe)) and self.runner == self._run:
            return {"available": False, "enabled": False, "reason": "Windows PowerShell was not found"}
        return {"available": True, "enabled": True, "reason": "Get-AuthenticodeSignature via a fixed script"}

    def _result(self, status, *, limitations=(), **fields):
        lim = list(BASE_LIMITATIONS) + list(limitations)
        out = {"status": status, "raw_status": None, "status_message": None, "signature_type": "unknown",
               "is_os_binary": None, "signer": None, "signer_certificate": None, "timestamped": None, "timestamper": None,
               "observed_at": self._now(), "tool": TOOL, "limitations": lim}
        out.update(fields)
        return out

    def _now(self):
        return iso(self.clock.now())

    def observe(self, path):
        """Return the normalized signature observation (status in ``STATUSES``). Never raises for tool failures."""
        feat = self.feature()
        if not feat["available"]:
            return self._result("error", limitations=[f"Signature check unavailable: {feat['reason']}. Status is unknown, not clean."])
        try:
            res = self.runner(build_argv(path, self.exe), self.timeout_s)
        except (OSError, ValueError) as e:
            return self._result("error", limitations=[f"Signature check could not start ({type(e).__name__}). Status is unknown, not clean."])
        if res.timed_out:
            return self._result("error", limitations=["Signature check timed out. Status is unknown, not clean."])
        doc = None
        for line in reversed(res.stdout.decode("utf-8", "replace").strip().splitlines()):
            try:
                doc = json.loads(line)
                break
            except ValueError:
                continue
        if not isinstance(doc, dict) or doc.get("ok") is not True or not isinstance(doc.get("status"), str):
            return self._result("error", limitations=["Signature check returned no usable result. Status is unknown, not clean."])
        raw = doc["status"]
        status = STATUS_MAP.get(raw, "unverified")
        sig_type = TYPES.get(doc.get("signature_type"), "unknown")
        signer, ts = _cert(doc.get("signer")), _cert(doc.get("timestamper"))
        lim = []
        if status == "unsigned":
            lim.append("No embedded signature and no matching catalog signature on this system were found.")
        if status == "invalid":
            lim.append("The signature is present but does not verify (content changed after signing or the chain is not trusted).")
        if status == "unverified":
            lim.append(f"Windows could not verify the signature ({sanitize(raw, 40)}); this is not the same as unsigned or invalid.")
        if sig_type == "catalog":
            lim.append("Catalog-signed: the signature is held in a Windows catalog, not in the file; a copy of this file on "
                       "another system may appear unsigned.")
        if signer and not ts and status == "valid":
            lim.append("The signature is not timestamped; it stops validating once the signing certificate expires.")
        lim.append("Observed on the file path at a point in time, after Sentinel re-verified the file's bytes and while it "
                   "held the file locked against writes, deletes and renames.")
        return self._result(status, limitations=lim, raw_status=sanitize(raw, 40),
                            status_message=sanitize(doc["status_message"].replace(path, "<file>"), 300)
                            if isinstance(doc.get("status_message"), str) else None,
                            signature_type=sig_type,
                            is_os_binary=doc.get("is_os_binary") if isinstance(doc.get("is_os_binary"), bool) else None,
                            signer=_cn(signer and signer["subject"]), signer_certificate=signer,
                            timestamped=bool(ts), timestamper=_cn(ts and ts["subject"]))
