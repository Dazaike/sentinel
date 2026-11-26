"""Ghidra headless adapter: install pinning, version (read from a file, never by executing anything), the fixed
command line, the bounded run and the parser for the export script's JSON-lines output.

Nothing is installed or downloaded. The user points ``POST /deep/tools/ghidra/config {path}`` at an unpacked Ghidra
directory (or its ``support\\analyzeHeadless.bat``). The launcher files and ``Ghidra\\application.properties`` are
hashed and re-hashed before every run; a change blocks the run. ``analyzeHeadless.bat`` starts Ghidra's Java runtime:
that is the configured *tool* running. The sample is never ``argv[0]``: Sentinel copies the identity-verified bytes
to ``sample.bin`` in a private work directory and passes that path as the ``-import`` data argument only.

Batch files are interpreted by ``cmd.exe``, which re-parses their arguments (``&``, ``|``, ``%``, ``^``, ``!`` ...).
Every argument is therefore built by Sentinel from a restricted character set; sample-controlled text never reaches
the command line. ``GhidraTool.runner`` (default: static analysis's ``run_bounded``) is the test seam.
"""
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile

from sentinel.foundation.artifacts import check_path
from sentinel.foundation.errors import ApiError, FeatureUnavailable, NotFound, ValidationFailed
from sentinel.foundation.util import digest, dumps, iso, loads
from sentinel.staticanalysis.peparse import sanitize
from sentinel.staticanalysis.runner import child_env, run_bounded

TOOL_ID = "ghidra"
TOOL_NAME = "Ghidra (headless)"
HEADLESS = ("support", "analyzeHeadless.bat")
PROPERTIES = ("Ghidra", "application.properties")
REQUIRED = (HEADLESS, ("support", "launch.bat"), PROPERTIES)
OPTIONAL = (("support", "launch.properties"), ("support", "LaunchSupport.jar"),
            ("Ghidra", "Framework", "Utility", "lib", "Utility.jar"))
MAX_PIN_BYTES = 256 * 1024 * 1024
MAX_PROPERTIES_BYTES = 64 * 1024
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
# Only these characters may appear in any path on the batch command line (no cmd.exe metacharacters).
SAFE_PATH = re.compile(r"^[A-Za-z]:\\[A-Za-z0-9 _.\-\\]*$")
VERSION_RE = re.compile(r"^\d{1,3}(?:\.\d{1,4}){1,3}(?:[-_.][A-Za-z0-9]{1,20})?$")

SCRIPT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ghidra_scripts")
SCRIPT_NAME = "SentinelExport.java"
EXPORT_FORMAT = "sentinel-ghidra-export"
EXPORT_VERSION = 1
DECOMPILE_TIMEOUT_S = 30
MAX_CPU = 2

LIMITATIONS = [
    "Ghidra runs headless with a fixed Sentinel export script in a separate temporary project that is deleted "
    "afterwards; it analyses a verified copy of the file and never executes it.",
    "Only the launcher files and application.properties are pinned by hash; Ghidra's other jar files are trusted as "
    "installed. Java is located by Ghidra's own launcher.",
    "Ghidra has no network features in headless analysis, but Sentinel cannot firewall the Java process; it runs "
    "under the same user account inside a kill-on-close job object.",
]


def _reject(code, message, path="$.path"):
    raise ValidationFailed(message, [{"path": path, "code": code, "message": message}])


def _lstat(p, *, want_dir=False, field="$.path"):
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        _reject("missing", f"{os.path.basename(p) or p} does not exist", field)
    except OSError:
        _reject("unreadable", "the path cannot be accessed", field)
    if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
        _reject("link", "symbolic links and reparse points are not accepted", field)
    if want_dir and not stat.S_ISDIR(st.st_mode):
        _reject("not_directory", "the Ghidra path must be the install directory or support\\analyzeHeadless.bat", field)
    if not want_dir and not stat.S_ISREG(st.st_mode):
        _reject("not_regular_file", f"{os.path.basename(p)} is not a regular file", field)
    if os.path.normcase(os.path.realpath(p)) != os.path.normcase(p):
        _reject("ambiguous_path", "the path resolves to a different location (link, junction or short name)", field)
    return st


def _hash(p, cap=MAX_PIN_BYTES):
    h, size = hashlib.sha256(), 0
    try:
        with open(p, "rb") as fh:
            while True:
                chunk = fh.read(1 << 20)
                if not chunk:
                    break
                size += len(chunk)
                if size > cap:
                    _reject("too_large", f"{os.path.basename(p)} is larger than expected")
                h.update(chunk)
    except OSError:
        _reject("unreadable", f"{os.path.basename(p)} cannot be read")
    return h.hexdigest(), size


def resolve_install(path):
    """``path`` = install dir or ``<install>\\support\\analyzeHeadless.bat`` -> validated install dir; else 422."""
    p = check_path(path)  # rejects UNC, device, relative, ADS, '..', wildcards, control characters
    if os.path.basename(p).lower() == "analyzeheadless.bat":
        support = os.path.dirname(p)
        if os.path.basename(support).lower() != "support":
            _reject("unexpected_layout", "analyzeHeadless.bat must be inside the Ghidra install's support directory")
        p = os.path.dirname(support)
    if not SAFE_PATH.match(p):
        _reject("unsafe_path_characters", "the Ghidra path may contain only letters, digits, spaces, '_', '-', '.' and "
                                          "'\\' because it is passed to a batch file")
    _lstat(p, want_dir=True)
    for d in ("support", "Ghidra"):
        _lstat(os.path.join(p, d), want_dir=True)
    return p


def read_properties(install):
    p = os.path.join(install, *PROPERTIES)
    _lstat(p)
    try:
        with open(p, "rb") as fh:
            raw = fh.read(MAX_PROPERTIES_BYTES + 1)
    except OSError:
        _reject("unreadable", "application.properties cannot be read")
    if len(raw) > MAX_PROPERTIES_BYTES:
        _reject("not_ghidra", "application.properties is unexpectedly large")
    props = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "!")) or "=" not in line:
            continue
        k, _, v = line.partition("=")
        props[k.strip()] = v.strip()
    if props.get("application.name") != "Ghidra":
        _reject("not_ghidra", "application.properties does not describe a Ghidra installation")
    version = props.get("application.version", "")
    if not VERSION_RE.match(version):
        _reject("not_ghidra", "application.properties has no recognizable application.version")
    release = props.get("application.release.name", "")
    return {"version": version, "release": sanitize(release, 40) if release else None}


def pin(install):
    """Hash the launcher chain: required files must exist; optional ones are pinned as present/absent."""
    pins = []
    for rel in REQUIRED + OPTIONAL:
        fp = os.path.join(install, *rel)
        name = "\\".join(rel)
        if rel in OPTIONAL and not os.path.lexists(fp):
            pins.append([name, None, None])
            continue
        _lstat(fp)
        sha, size = _hash(fp)
        pins.append([name, sha, size])
    return pins


class GhidraTool:
    def __init__(self, ctx):
        self.ctx = ctx
        self.runner = run_bounded

    # -- persistence / status

    def _row(self, tool_id=TOOL_ID):
        if tool_id != TOOL_ID:
            raise NotFound("tool")
        return self.ctx.db.query_one("SELECT * FROM deep_tools WHERE id = ?", (TOOL_ID,))

    def _set_status(self, status, reason=None, **fields):
        sets = ["status = ?", "reason = ?", "updated_at = ?"] + [f"{k} = ?" for k in fields]
        self.ctx.db.execute(f"UPDATE deep_tools SET {', '.join(sets)} WHERE id = ?",
                            [status, reason, iso(self.ctx.clock.now()), *fields.values(), TOOL_ID])

    def _quick_status(self, row):
        """Cheap size/presence check for listings; the full re-hash happens before every run."""
        for name, sha, size in loads(row["pins"], []):
            fp = os.path.join(row["install_dir"], *name.split("\\"))
            try:
                st = os.lstat(fp)
            except OSError:
                if sha is None:
                    continue
                return "missing", f"{name} no longer exists"
            if sha is None:
                return "changed", f"{name} appeared since Ghidra was configured; reconfigure it"
            if st.st_size != size:
                return "changed", f"{name} changed since Ghidra was configured; reconfigure it"
        return row["status"], row["reason"]

    def item(self, tool_id=TOOL_ID):
        row = self._row(tool_id)
        out = {"id": TOOL_ID, "name": TOOL_NAME,
               "description": "NSA Ghidra headless analyzer with Sentinel's fixed export script (function metadata, "
                              "cross-references, selected pseudocode).",
               "configured": bool(row), "available": False, "version": None, "release": None, "status": "unconfigured",
               "reason": "not configured; set the Ghidra install directory with POST /deep/tools/ghidra/config",
               "path": None, "headless_path": None, "pin_digest": None, "configured_at": None, "checked_at": None,
               "limitations": list(LIMITATIONS)}
        if row:
            status, reason = self._quick_status(row)
            ver = loads(row["version"]) if row["version"] else {}
            out.update({"version": ver.get("version"), "release": ver.get("release"), "status": status, "reason": reason,
                        "path": row["install_dir"], "headless_path": row["headless_path"], "pin_digest": row["pin_digest"],
                        "configured_at": row["configured_at"], "checked_at": row["checked_at"],
                        "available": status == "ok" and bool(ver.get("version"))})
        return out

    def list(self):
        return [self.item()]

    def configure(self, tool_id, path, *, actor="user", request_id=None):
        self._row(tool_id)  # 404 for unknown tool ids
        if path is None:
            self.ctx.db.execute("DELETE FROM deep_tools WHERE id = ?", (TOOL_ID,))
            self.ctx.audit.record("settings", "deep.tool.unconfigure", actor=actor, target=TOOL_ID, request_id=request_id)
            return self.item()
        install = resolve_install(path)
        pins = pin(install)
        version = read_properties(install)
        for name, sha, _ in pins:
            if sha and self.ctx.artifacts.list(sha256=sha, limit=1)[1]:
                _reject("tool_is_artifact", f"{name} is registered as an artifact under analysis and cannot be part of the tool")
        now = iso(self.ctx.clock.now())
        headless = os.path.join(install, *HEADLESS)
        self.ctx.db.execute(
            "INSERT INTO deep_tools(id, install_dir, headless_path, pins, pin_digest, version, status, reason, configured_at,"
            " checked_at, updated_at) VALUES (?,?,?,?,?,?,'ok',NULL,?,?,?) ON CONFLICT(id) DO UPDATE SET"
            " install_dir=excluded.install_dir, headless_path=excluded.headless_path, pins=excluded.pins,"
            " pin_digest=excluded.pin_digest, version=excluded.version, status='ok', reason=NULL,"
            " configured_at=excluded.configured_at, checked_at=excluded.checked_at, updated_at=excluded.updated_at",
            (TOOL_ID, install, headless, dumps(pins), digest(pins), dumps(version), now, now, now))
        self.ctx.audit.record("settings", "deep.tool.configure", actor=actor, target=TOOL_ID, request_id=request_id,
                              details={"pin_digest": digest(pins), "version": version["version"]})
        return self.item()

    def verify(self):
        """Re-hash the pinned launcher files; mark the tool and refuse (feature_unavailable) on any difference."""
        row = self._row()
        if not row:
            raise FeatureUnavailable("tool ghidra", "not configured")
        try:
            install = resolve_install(row["install_dir"])
            pins = pin(install)
            version = read_properties(install)
        except ValidationFailed as e:
            code = e.details["errors"][0]["code"]
            self._set_status("missing" if code == "missing" else "changed", f"configured install failed validation: {code}")
            raise FeatureUnavailable("tool ghidra", f"configured install failed validation ({code})") from None
        if digest(pins) != row["pin_digest"]:
            changed = [p[0] for p, q in zip(pins, loads(row["pins"], [])) if p != q]
            self._set_status("changed", "pinned Ghidra launcher files changed since configuration; reconfigure it")
            self.ctx.audit.record("execution", "deep.tool.changed", outcome="refused", target=TOOL_ID,
                                  details={"expected": row["pin_digest"], "found": digest(pins), "files": changed})
            raise FeatureUnavailable("tool ghidra", "the Ghidra installation changed since it was configured")
        self._set_status("ok", None, checked_at=iso(self.ctx.clock.now()), version=dumps(version))
        return self._row()

    # -- execution

    def workdir(self):
        base = os.path.join(self.ctx.config.data_dir, "deep_tmp")
        os.makedirs(base, exist_ok=True)
        return os.path.realpath(tempfile.mkdtemp(prefix="ghidra-", dir=base))

    @staticmethod
    def argv(row, work, *, sample, max_functions, max_pseudo, max_chars, analysis_timeout_s):
        """Fixed argument template. Every path is Sentinel-built under the private work directory."""
        out = os.path.join(work, "out", "functions.jsonl")
        argv = [row["headless_path"], os.path.join(work, "project"), "sentinel",
                "-import", sample, "-loader", "PeLoader",
                "-scriptPath", os.path.join(work, "scripts"),
                "-postScript", SCRIPT_NAME, out, str(int(max_functions)), str(int(max_pseudo)), str(int(max_chars)),
                str(DECOMPILE_TIMEOUT_S),
                "-deleteProject", "-analysisTimeoutPerFile", str(int(analysis_timeout_s)), "-max-cpu", str(MAX_CPU),
                "-log", os.path.join(work, "logs", "application.log"),
                "-scriptlog", os.path.join(work, "logs", "script.log")]
        for a in argv:
            if os.path.isabs(a) and not SAFE_PATH.match(a):
                raise FeatureUnavailable("tool ghidra", "Sentinel's data directory path contains characters that are "
                                                        "unsafe on a batch-file command line")
            if not re.fullmatch(r"[A-Za-z0-9 _.\-\\:]+", a):
                raise FeatureUnavailable("tool ghidra", "refusing an unsafe batch-file argument")
        return argv, out

    def run(self, argv, work, *, timeout_s, memory_mb, max_stdout, cancel_check):
        env = child_env(os.path.join(work, "tmp"))
        java_home = os.environ.get("JAVA_HOME")
        if java_home and SAFE_PATH.match(java_home):
            env["JAVA_HOME"] = java_home  # Ghidra's launcher may need it; no secrets live here
        return self.runner(argv, timeout_s=timeout_s, max_stdout=max_stdout, cwd=work, env=env, memory_mb=memory_mb,
                           single_process=False, ui_restricted=True, cancel_check=cancel_check)


def script_bytes():
    with open(os.path.join(SCRIPT_DIR, SCRIPT_NAME), "rb") as fh:
        return fh.read()


def prepare_workdir(work, sample_bytes, sample_sha):
    """Write the verified sample copy and the export script; return the copy's path."""
    for d in ("in", "out", "scripts", "logs", "tmp", "project"):
        os.makedirs(os.path.join(work, d), exist_ok=True)
    sample = os.path.join(work, "in", "sample.bin")
    with open(sample, "wb") as fh:
        fh.write(sample_bytes)
    if file_sha256(sample) != sample_sha:
        raise ApiError("internal", "the verified sample copy could not be written intact")
    script = script_bytes()
    with open(os.path.join(work, "scripts", SCRIPT_NAME), "wb") as fh:
        fh.write(script)
    return sample, hashlib.sha256(script).hexdigest()


def file_sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def cleanup(work):
    shutil.rmtree(work, ignore_errors=True)


# -- export parser (tool output is untrusted data)

ADDR_RE = re.compile(r"^[0-9a-fA-F]{1,16}$")
MAX_LINE = 4 * 1024 * 1024
MAX_EDGES = 2000
MAX_IMPORTS = 500
MAX_STRINGS = 32


def _text(v, cap):
    return sanitize(v, cap) if isinstance(v, str) else None


def _int(v, lo=0, hi=2 ** 40):
    return v if isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi else None


def clean_pseudocode(text, max_chars):
    """Keep line breaks; escape every other control/bidi/zero-width character; cap the length."""
    text = text.replace("\r\n", "\n").replace("\t", "    ")
    cut = len(text) > max_chars
    text = text[:max_chars]
    return "\n".join(sanitize(line, max_chars + 1) for line in text.split("\n")), cut


def parse_export(path, *, max_bytes, max_functions, max_chars):
    """Parse the JSON-lines export. Returns a dict; never raises for bad content (bad lines are counted)."""
    res = {"header": None, "functions": [], "pseudocode": {}, "complete": False, "truncated": False,
           "output_truncated": False, "bad_lines": 0, "end": None}
    try:
        with open(path, "rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError:
        return res
    if len(raw) > max_bytes:
        res["output_truncated"] = True
        raw = raw[:max_bytes]
    lines = raw.split(b"\n")
    if not raw.endswith(b"\n"):
        lines = lines[:-1]  # the last line was cut mid-write
    seen = set()
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        if len(line) > MAX_LINE:
            res["bad_lines"] += 1
            continue
        try:
            rec = json.loads(line.decode("utf-8", "replace"), parse_constant=lambda c: None)
        except ValueError:
            res["bad_lines"] += 1
            continue
        if not isinstance(rec, dict):
            res["bad_lines"] += 1
            continue
        typ = rec.get("type")
        if res["header"] is None:
            if typ != "header" or rec.get("format") != EXPORT_FORMAT or rec.get("version") != EXPORT_VERSION:
                return res  # not our export: nothing in it is trusted
            prog = rec.get("program") if isinstance(rec.get("program"), dict) else {}
            res["header"] = {"ghidra_version": _text(rec.get("ghidra_version"), 40),
                             "program": {k: _text(prog.get(k), 120) for k in ("language", "compiler", "executable_format",
                                                                              "image_base")}}
            continue
        if typ == "function":
            fn = _function(rec)
            if fn is None or fn["address"] in seen:
                res["bad_lines"] += 1
                continue
            if len(res["functions"]) >= max_functions:
                res["truncated"] = True
                continue
            seen.add(fn["address"])
            res["functions"].append(fn)
        elif typ == "pseudocode":
            addr = rec.get("address")
            if not isinstance(addr, str) or addr.lower() not in seen:
                res["bad_lines"] += 1
                continue
            if isinstance(rec.get("text"), str):
                text, cut = clean_pseudocode(rec["text"], max_chars)
                res["pseudocode"][addr.lower()] = (text, cut or rec.get("truncated") is True)
        elif typ == "end":
            res["complete"] = True
            res["truncated"] = res["truncated"] or rec.get("truncated") is True
            res["end"] = {"functions": _int(rec.get("functions")), "pseudocode": _int(rec.get("pseudocode"))}
            break
        else:
            res["bad_lines"] += 1
    return res


def _addr_list(v, cap):
    out = []
    for a in v if isinstance(v, list) else []:
        if isinstance(a, str) and ADDR_RE.match(a) and a.lower() not in out:
            out.append(a.lower())
            if len(out) >= cap:
                break
    return out


def _function(rec):
    addr = rec.get("address")
    if not isinstance(addr, str) or not ADDR_RE.match(addr):
        return None
    name = _text(rec.get("name"), 256)
    size = _int(rec.get("size"), 0, 2 ** 32)
    if not name or size is None or not isinstance(rec.get("is_thunk"), bool):
        return None
    imports = []
    for imp in (rec.get("imports") if isinstance(rec.get("imports"), list) else [])[:MAX_IMPORTS]:
        if isinstance(imp, dict) and isinstance(imp.get("name"), str) and imp["name"]:
            entry = {"dll": _text(imp.get("dll"), 128) or "", "name": _text(imp["name"], 128)}
            if entry not in imports:
                imports.append(entry)
    strings = []
    for s in (rec.get("strings") if isinstance(rec.get("strings"), list) else [])[:MAX_STRINGS]:
        if isinstance(s, str) and s:
            v = sanitize(s, 256)
            if v not in strings:
                strings.append(v)
    return {"address": addr.lower(), "name": name, "size": size, "is_thunk": rec["is_thunk"],
            "signature": _text(rec.get("signature"), 512), "xrefs_in": _int(rec.get("xrefs_in")) or 0,
            "calls": _addr_list(rec.get("calls"), MAX_EDGES), "called_by": _addr_list(rec.get("called_by"), MAX_EDGES),
            "imports": imports, "strings": strings}
