"""Optional local analysis tools: capa, FLOSS, Detect It Easy (diec) and YARA.

Nothing is installed or downloaded. The user configures each tool with ``POST /tools/:id/config {path}``: the path
must be an existing, local, non-link ``.exe`` that is a PE file; its SHA-256 is recorded and re-checked before every
run. YARA rules come only from a user-configured local directory. Runs use fixed argument templates (the analyzed
file is only ever a data argument, never ``argv[0]``), ``shell=False``, a private working/temp directory, timeouts,
output caps and a kill-on-close job object. These tools read the file; none of them executes it (FLOSS emulates
selected functions in its own CPU emulator, which is not native execution). ``ToolManager.runner`` is the test seam.
"""
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
from dataclasses import dataclass, field
from typing import Callable

from sentinel.foundation.artifacts import check_path, sniff
from sentinel.foundation.errors import ApiError, FeatureUnavailable, NotFound, ValidationFailed
from sentinel.foundation.util import digest, iso

from .capabilities import CATEGORIES, _item
from .peparse import sanitize
from .runner import child_env, run_bounded

MAX_TOOL_BYTES = 1024 * 1024 * 1024
MAX_RULE_FILES = 256
MAX_RULE_BYTES = 4 * 1024 * 1024
VERSION_RE = re.compile(r"\bv?(\d{1,4}\.\d{1,4}(?:\.\d{1,6}){0,2}(?:[-+][0-9A-Za-z.]{1,20})?)")
YARA_RULE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
ATTACK_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
FILE_ATTRIBUTE_REPARSE_POINT = 0x400


def _reject(code, message, path="$.path"):
    raise ValidationFailed(message, [{"path": path, "code": code, "message": message}])


def _lstat(p, path_field, want_dir=False):
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        _reject("missing", "the path does not exist", path_field)
    except OSError:
        _reject("unreadable", "the path cannot be accessed", path_field)
    if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
        _reject("link", "symbolic links and reparse points are not accepted", path_field)
    if want_dir and not stat.S_ISDIR(st.st_mode):
        _reject("not_directory", "the path is not a directory", path_field)
    if not want_dir and not stat.S_ISREG(st.st_mode):
        _reject("not_regular_file", "the path is not a regular file", path_field)
    if os.path.normcase(os.path.realpath(p)) != os.path.normcase(p):
        _reject("ambiguous_path", "the path resolves to a different location (link, junction or short name)", path_field)
    return st


def _hash_file(p, cap):
    h, size = hashlib.sha256(), 0
    with open(p, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            size += len(chunk)
            if size > cap:
                raise ApiError("payload_too_large", "file is larger than the allowed size")
            h.update(chunk)
    return h.hexdigest(), size


def validate_exe(path, name_prefix=None):
    """Local, existing, non-link ``.exe`` PE file whose name starts with ``name_prefix`` (so an interpreter or shell
    such as python.exe or cmd.exe can never be configured as a tool) -> ``(path, sha256, size, mtime_ns)``; else 422."""
    p = check_path(path)  # rejects UNC, device, relative, ADS, '..', wildcard/control characters
    if not p.lower().endswith(".exe"):
        _reject("not_exe", "tool path must name a .exe file")
    if name_prefix and not os.path.basename(p).lower().startswith(name_prefix):
        _reject("unexpected_tool_name", f"the executable's file name must start with '{name_prefix}'")
    st = _lstat(p, "$.path")
    try:
        with open(p, "rb") as fh:
            head = fh.read(4096)
        if sniff(head, p) != "pe":
            _reject("not_pe", "tool file is not a Windows PE executable")
        sha, size = _hash_file(p, MAX_TOOL_BYTES)
    except OSError:
        _reject("unreadable", "tool file cannot be read")
    return p, sha, size, st.st_mtime_ns


def rule_files(rules_dir):
    """Direct ``.yar``/``.yara`` children of a validated directory -> ``(files, digest)``; 422 when none qualify."""
    p = check_path(rules_dir)
    _lstat(p, "$.rules_dir", want_dir=True)
    files, entries = [], []
    try:
        names = sorted(os.listdir(p))
    except OSError:
        _reject("unreadable", "rules directory cannot be listed", "$.rules_dir")
    for name in names:
        if not name.lower().endswith((".yar", ".yara")):
            continue
        fp = os.path.join(p, name)
        try:
            fp = check_path(fp)
            st = os.lstat(fp)
        except (ValidationFailed, OSError):
            continue
        if not stat.S_ISREG(st.st_mode) or getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
            continue
        if st.st_size > MAX_RULE_BYTES:
            continue
        if len(files) >= MAX_RULE_FILES:
            break
        sha, _ = _hash_file(fp, MAX_RULE_BYTES)
        files.append(fp)
        entries.append([name, sha])
    if not files:
        _reject("no_rules", "rules directory contains no readable .yar/.yara files", "$.rules_dir")
    return p, files, digest(entries)


# -- output parsers (tool output is untrusted data)

CAPA_NAMESPACES = [
    ("host-interaction/process/inject", "injection"), ("collection/keylog", "keyboard_monitoring"),
    ("collection/screenshot", "screen_capture"), ("data-manipulation/encryption", "cryptography"),
    ("data-manipulation/hashing", "cryptography"), ("persistence", "persistence"), ("communication", "network"),
    ("credential", "credential_access"), ("password", "credential_access"), ("host-interaction/process/create", "process_creation"),
    ("privilege", "privilege"), ("host-interaction/driver", "privilege"),
]


def _json(stdout):
    doc = json.loads(stdout.decode("utf-8", "replace"), parse_constant=lambda c: None)
    if not isinstance(doc, dict):
        raise ValueError("tool output is not a JSON object")
    return doc


def parse_capa(stdout, sample_path):
    rules = _json(stdout).get("rules")
    if not isinstance(rules, dict):
        raise ValueError("capa output has no rules object")
    matches, caps = [], []
    for name, r in list(rules.items())[:1000]:
        if not isinstance(name, str) or not isinstance(r, dict):
            continue
        meta = r.get("meta") if isinstance(r.get("meta"), dict) else {}
        if meta.get("lib") is True:
            continue
        ns = meta.get("namespace") if isinstance(meta.get("namespace"), str) else ""
        attack = []
        for a in meta.get("attack") or []:
            aid = a.get("id") if isinstance(a, dict) else a
            if isinstance(aid, str) and ATTACK_RE.match(aid):
                attack.append(aid)
        rule = sanitize(name, 200)
        matches.append({"rule": rule, "namespace": sanitize(ns, 200), "attack": attack[:10]})
        cat = next((c for prefix, c in CAPA_NAMESPACES if prefix in ns.lower()), None)
        if cat in CATEGORIES and len(caps) < 200:
            caps.append(_item(f"capa:{rule}", cat, rule, "inferred", "medium",
                              "capa matched this rule statically (pattern match over disassembly, not runtime observation).",
                              [{"type": "tool_rule", "value": f"capa: {rule}"}], source="capa", tag=rule))
        if len(matches) >= 300:
            break
    return {"findings": {"match_count": len(matches), "matches": matches}, "capabilities": caps}


def parse_floss(stdout, sample_path):
    strings = _json(stdout).get("strings")
    if not isinstance(strings, dict):
        raise ValueError("FLOSS output has no strings object")
    out, counts = [], {}
    for key, enc in (("decoded_strings", "floss_decoded"), ("stack_strings", "floss_stack"), ("tight_strings", "floss_tight")):
        items = strings.get(key) if isinstance(strings.get(key), list) else []
        counts[enc] = len(items)
        for s in items:
            v = s.get("string") if isinstance(s, dict) else s
            if isinstance(v, str) and v and len(out) < 5000:
                out.append([enc, sanitize(v, 1024), len(v)])
    return {"findings": {"counts": counts, "strings_kept": len(out)}, "strings": out}


def parse_die(stdout, sample_path):
    doc = _json(stdout)
    detects = doc.get("detects") if isinstance(doc.get("detects"), list) else []
    rows, packing = [], []
    for d in detects[:20]:
        values = d.get("values") if isinstance(d, dict) and isinstance(d.get("values"), list) else [d]
        for v in values[:50]:
            if not isinstance(v, dict):
                continue
            typ, name, ver = (sanitize(v.get(k), 80) if isinstance(v.get(k), str) else "" for k in ("type", "name", "version"))
            if not (typ or name):
                continue
            rows.append({"type": typ, "name": name, "version": ver})
            if typ.lower() in ("packer", "protector", "cryptor"):
                packing.append(f"Detect It Easy reports {typ.lower()} {name} {ver}".strip())
    return {"findings": {"detections": rows[:100]}, "packing_reasons": packing[:10]}


def parse_yara(stdout, sample_path):
    rules = []
    for line in stdout.decode("utf-8", "replace").splitlines()[:5000]:
        rule, _, target = line.partition(" ")  # yara -w prints "<rule> <target>" per match
        if target.strip() == sample_path and YARA_RULE_RE.match(rule) and rule not in rules:
            rules.append(rule)
        if len(rules) >= 500:
            break
    return {"findings": {"match_count": len(rules), "matches": rules}}


@dataclass
class ToolSpec:
    id: str
    name: str
    description: str
    version_args: tuple
    run_args: Callable  # (sample_path, rule_files) -> [str]
    parse: Callable  # (stdout, sample_path) -> dict
    needs_rules: bool = False
    exe_prefix: str = ""
    max_output: int = 32 * 1024 * 1024
    notes: list = field(default_factory=list)


SPECS = {
    "capa": ToolSpec("capa", "capa", "Mandiant capa: rule-based capability detection over disassembly.", ("--version",),
                     lambda s, r: ["-j", "-q", s], parse_capa, exe_prefix="capa",
                     notes=["Uses the rules bundled with the standalone capa.exe; output format may vary by version."]),
    "floss": ToolSpec("floss", "FLOSS", "Mandiant FLOSS: obfuscated, stack and tight string recovery.", ("--version",),
                      lambda s, r: ["-j", "-q", "--no", "static", s], parse_floss, exe_prefix="floss",
                      notes=["FLOSS emulates selected functions in its own emulator (not native execution)."]),
    "die": ToolSpec("die", "Detect It Easy", "Detect It Easy console (diec): compiler, packer and protector identification.",
                    ("--version",), lambda s, r: ["-j", s], parse_die, exe_prefix="diec",
                    notes=["diec JSON layout differs between versions; unknown layouts are reported as errors."]),
    "yara": ToolSpec("yara", "YARA", "YARA rule matching with rules from a user-configured local directory.", ("--version",),
                     lambda s, r: ["-w", *r, s], parse_yara, needs_rules=True, max_output=4 * 1024 * 1024, exe_prefix="yara",
                     notes=["Only rule files directly inside the configured directory are used; no rules are downloaded."]),
}


class ToolManager:
    def __init__(self, ctx):
        self.ctx = ctx
        self.runner = run_bounded

    # -- persistence

    def _row(self, tool_id):
        if tool_id not in SPECS:
            raise NotFound("tool")
        return self.ctx.db.query_one("SELECT * FROM static_tools WHERE id = ?", (tool_id,))

    def _set_status(self, tool_id, status, reason=None, **fields):
        sets = ["status = ?", "reason = ?", "updated_at = ?"] + [f"{k} = ?" for k in fields]
        self.ctx.db.execute(f"UPDATE static_tools SET {', '.join(sets)} WHERE id = ?",
                            [status, reason, iso(self.ctx.clock.now()), *fields.values(), tool_id])

    def _quick_status(self, row):
        """Cheap stat-based check for listings (full hash happens before every run)."""
        try:
            st = os.lstat(row["path"])
        except OSError:
            return "missing", "the configured file no longer exists"
        if st.st_size != row["size"] or st.st_mtime_ns != row["mtime_ns"]:
            return "changed", "the configured file changed since it was configured; reconfigure it"
        return row["status"], row["reason"]

    def item(self, tool_id):
        spec, row = SPECS.get(tool_id), self._row(tool_id)
        out = {"id": spec.id, "name": spec.name, "description": spec.description, "configured": bool(row),
               "available": False, "version": None, "status": "unconfigured",
               "reason": "not configured; set a local tool path with POST /tools/%s/config" % spec.id,
               "path": None, "sha256": None, "requires_rules": spec.needs_rules, "rules_dir": None,
               "configured_at": None, "checked_at": None, "limitations": list(spec.notes)}
        if row:
            status, reason = self._quick_status(row)
            out.update({"version": row["version"], "status": status, "reason": reason, "path": row["path"],
                        "sha256": row["sha256"], "rules_dir": row["rules_dir"], "configured_at": row["configured_at"],
                        "checked_at": row["checked_at"], "available": status == "ok" and bool(row["version"])})
        return out

    def list(self):
        return [self.item(t) for t in SPECS]

    def configure(self, tool_id, path, rules_dir=None, *, actor="user", request_id=None):
        spec = SPECS.get(tool_id)
        if spec is None:
            raise NotFound("tool")
        if path is None:
            self.ctx.db.execute("DELETE FROM static_tools WHERE id = ?", (tool_id,))
            self.ctx.audit.record("settings", "static.tool.unconfigure", actor=actor, target=tool_id, request_id=request_id)
            return self.item(tool_id)
        p, sha, size, mtime = validate_exe(path, spec.exe_prefix)
        if self.ctx.artifacts.list(sha256=sha, limit=1)[1]:
            _reject("tool_is_artifact", "this file is registered as an artifact under analysis and cannot be configured as a tool")
        rdir = rdigest = None
        if spec.needs_rules:
            if not rules_dir:
                _reject("rules_required", "YARA needs a local rules directory (rules_dir)", "$.rules_dir")
            rdir, _, rdigest = rule_files(rules_dir)
        elif rules_dir:
            _reject("unexpected", "rules_dir applies to YARA only", "$.rules_dir")
        now = iso(self.ctx.clock.now())
        self.ctx.db.execute(
            "INSERT INTO static_tools(id, path, sha256, size, mtime_ns, version, status, reason, rules_dir, rules_digest,"
            " configured_at, checked_at, updated_at) VALUES (?,?,?,?,?,NULL,'configured',?,?,?,?,NULL,?)"
            " ON CONFLICT(id) DO UPDATE SET path=excluded.path, sha256=excluded.sha256, size=excluded.size,"
            " mtime_ns=excluded.mtime_ns, version=NULL, status='configured', reason=excluded.reason, rules_dir=excluded.rules_dir,"
            " rules_digest=excluded.rules_digest, configured_at=excluded.configured_at, checked_at=NULL, updated_at=excluded.updated_at",
            (tool_id, p, sha, size, mtime, "configured; run POST /tools/%s/test to check its version" % tool_id, rdir, rdigest, now, now))
        self.ctx.audit.record("settings", "static.tool.configure", actor=actor, target=tool_id, request_id=request_id,
                              details={"sha256": sha, "size": size, "rules_digest": rdigest})
        return self.item(tool_id)

    def verify(self, tool_id):
        """Re-hash the configured executable; mark and refuse when it changed or vanished."""
        row = self._row(tool_id)
        if not row:
            raise FeatureUnavailable(f"tool {tool_id}", "not configured")
        try:
            p, sha, size, mtime = validate_exe(row["path"], SPECS[tool_id].exe_prefix)
        except ValidationFailed as e:
            code = e.details["errors"][0]["code"]
            status = "missing" if code == "missing" else "changed"
            self._set_status(tool_id, status, f"configured file failed validation: {code}")
            raise FeatureUnavailable(f"tool {tool_id}", f"configured file failed validation ({code})") from None
        if sha != row["sha256"]:
            self._set_status(tool_id, "changed", "the executable's SHA-256 no longer matches the configured file")
            self.ctx.audit.record("execution", "static.tool.changed", outcome="refused", target=tool_id,
                                  details={"expected": row["sha256"], "found": sha})
            raise FeatureUnavailable(f"tool {tool_id}", "the executable changed since it was configured")
        if mtime != row["mtime_ns"]:
            self.ctx.db.execute("UPDATE static_tools SET mtime_ns = ? WHERE id = ?", (mtime, tool_id))
        return self._row(tool_id)

    # -- execution

    def _workdir(self):
        base = os.path.join(self.ctx.config.data_dir, "static_tmp")
        os.makedirs(base, exist_ok=True)
        return tempfile.mkdtemp(prefix="tool-", dir=base)

    def _exec(self, argv, *, timeout_s, max_output, cancel_check=None):
        work = self._workdir()
        env = child_env(work)
        try:
            return self.runner(argv, timeout_s=timeout_s, max_stdout=max_output, cwd=work, env=env, memory_mb=4096,
                               single_process=False, ui_restricted=True, cancel_check=cancel_check)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def probe(self, tool_id, *, cancel_check=None, actor="user"):
        """Run the fixed version command; record version and status. Returns the tool item."""
        self.ctx.policy.ensure_enabled("static.tool_run")
        row = self.verify(tool_id)
        spec = SPECS[tool_id]
        try:
            res = self._exec([row["path"], *spec.version_args], timeout_s=30, max_output=64 * 1024, cancel_check=cancel_check)
        except OSError as e:
            self._set_status(tool_id, "error", f"could not start the tool ({type(e).__name__})")
            return self.item(tool_id)
        text = (res.stdout + b"\n" + res.stderr).decode("utf-8", "replace")
        m = VERSION_RE.search(text)
        now = iso(self.ctx.clock.now())
        if res.timed_out or not m:
            reason = "version check timed out" if res.timed_out else "version could not be determined from the tool output"
            self._set_status(tool_id, "error", reason, checked_at=now, version=None)
        else:
            self._set_status(tool_id, "ok", None, checked_at=now, version=sanitize(m.group(1), 40))
        self.ctx.audit.record("execution", "static.tool.version", actor=actor, target=tool_id,
                              outcome="ok" if m and not res.timed_out else "error",
                              details={"exit_code": res.returncode, "duration_s": res.duration_s})
        return self.item(tool_id)

    def snapshot(self, *, probe_missing=True, cancel_check=None):
        """Tools usable for an advanced analysis: ``(runnable [{id, version, sha256, rules_digest}], skipped items)``."""
        runnable, skipped = [], []
        for tool_id in SPECS:
            row = self._row(tool_id)
            if not row:
                continue
            item = self.item(tool_id)
            if item["status"] in ("configured", "ok") and not item["version"] and probe_missing:
                item = self.probe(tool_id, cancel_check=cancel_check, actor="system")
            if not item["available"]:
                skipped.append({"id": tool_id, "version": item["version"], "status": "unavailable", "reason": item["reason"]})
                continue
            row = self._row(tool_id)
            runnable.append({"id": tool_id, "version": row["version"], "sha256": row["sha256"], "rules_digest": row["rules_digest"]})
        return runnable, skipped

    def run(self, snap, sample_path, sample_sha, *, timeout_s, cancel_check=None):
        """Run one tool on the artifact path. Returns a result dict; tool failures are results, not exceptions."""
        tool_id = snap["id"]
        spec = SPECS[tool_id]
        base = {"id": tool_id, "name": spec.name, "version": snap["version"], "status": "error", "reason": None,
                "duration_s": None, "exit_code": None, "findings": {}, "limitations": list(spec.notes)}
        try:
            row = self.verify(tool_id)
        except FeatureUnavailable as e:
            return {**base, "status": "unavailable", "reason": e.details.get("reason")}
        if row["sha256"] != snap["sha256"] or row["version"] != snap["version"]:
            return {**base, "status": "unavailable", "reason": "tool configuration changed during the analysis"}
        if os.path.normcase(row["path"]) == os.path.normcase(sample_path) or row["sha256"] == sample_sha:
            return {**base, "status": "refused", "reason": "the analyzed file cannot be run as a tool"}
        rules = []
        if spec.needs_rules:
            try:
                _, rules, rdigest = rule_files(row["rules_dir"])
            except ValidationFailed as e:
                return {**base, "reason": f"rules directory failed validation ({e.details['errors'][0]['code']})"}
            if rdigest != snap["rules_digest"]:
                return {**base, "status": "unavailable", "reason": "YARA rules changed since the tool was configured; reconfigure it"}
        argv = [row["path"], *spec.run_args(sample_path, rules)]
        if os.path.normcase(argv[0]) == os.path.normcase(sample_path):  # defence in depth: never execute the sample
            return {**base, "status": "refused", "reason": "the analyzed file cannot be run as a tool"}
        try:
            res = self._exec(argv, timeout_s=timeout_s, max_output=spec.max_output, cancel_check=cancel_check)
        except OSError as e:
            return {**base, "reason": f"could not start the tool ({type(e).__name__})"}
        self.ctx.audit.record("execution", "static.tool_run", target=tool_id,
                              details={"version": snap["version"], "exit_code": res.returncode, "duration_s": res.duration_s,
                                       "timed_out": res.timed_out, "output_exceeded": res.output_exceeded})
        base.update({"duration_s": res.duration_s, "exit_code": res.returncode})
        if not res.contained and res.containment_error:
            base["limitations"].append("The tool ran without a job object: " + sanitize(res.containment_error, 200))
        if res.timed_out:
            return {**base, "status": "timeout", "reason": f"the tool exceeded {timeout_s} s and was stopped"}
        if res.output_exceeded:
            return {**base, "status": "output_limit", "reason": f"the tool's output exceeded {spec.max_output} bytes"}
        try:
            parsed = spec.parse(res.stdout, sample_path)
        except (ValueError, TypeError, AttributeError) as e:
            return {**base, "reason": f"tool output could not be parsed ({type(e).__name__}); exit code {res.returncode}"}
        base.update(parsed)
        base["status"] = "ok"
        return base
