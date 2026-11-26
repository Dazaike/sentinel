"""Rule catalog compatibility adapter.

The legacy engine in server.py has no rule IDs: the ``why`` string of a ``(sev, why)`` flag is the de-facto rule
identity, and several ``why`` strings are built at runtime (``f"Signature {st}"``, ``f"Implanted PE in {name}"``).
This module gives every deterministic legacy rule a stable ID and maps any flag the legacy functions produce back
to that ID. It never changes or re-runs legacy detection.

Rule families and where they come from in server.py:

- ``proc.*``   ``assess_proc``   live processes        (scope ``live_process``)
- ``conn.*``   ``assess_conn``   live connections      (scope ``live_connection``)
- ``text.*``   ``RULES``         text scan modules     (scope ``module_text``; IDs derived from the rule tuple)
- ``vt.*``     ``judge_vt``      autoruns table rows   (scope ``module_table``)
- ``sig.*``    ``staging_grade`` sigcheck table rows   (scope ``module_table``)
- ``mem.*``    ``hollows_table`` memory table rows     (scope ``module_table``)
- ``msert.*``  ``run_module``    Safety Scanner lines  (scope ``module_text``)

Function-rule IDs are fixed here; dynamic ``why`` strings are matched with templates (``{name}`` placeholders),
always together with the flag's severity. Text-rule IDs are ``text.<slug of why>.<6 hex of the rule tuple>``,
so they stay stable while the rule is unchanged and change when the rule changes.
"""
import hashlib
import inspect
import re
import threading

from sentinel.foundation.util import digest

ADAPTER_VERSION = "sentinel.rules.adapter/2"  # /2: high-severity identity rules are no longer exceptable
SEV = {"high": 3, "med": 2, "low": 1, "info": 0}
SEVERITIES = ("info", "low", "med", "high")

TEXT_MODULES = ("persistence", "tasks", "network", "artifacts")
MSERT_MODULES = ("msert_quick", "msert_full")
# module id -> rule family (server.py MODULES "kind": ps -> text, autoruns -> vt, sigcheck -> staging, hollows -> mem)
MODULE_FAMILY = {"persistence": "text", "tasks": "text", "network": "text", "artifacts": "text",
                 "autoruns": "vt", "sigcheck": "sig", "memory": "mem", "msert_quick": "msert", "msert_full": "msert"}
TABLE_FAMILIES = ("vt", "sig", "mem")
FAMILY_MODULE = {"vt": "autoruns", "sig": "sigcheck", "mem": "memory"}

# Table layouts written by server.py (csv_table / hollows_table); used when a stored row has no column list.
DEFAULT_COLUMNS = {
    "autoruns": ["Entry", "Category", "Entry Location", "Signer", "VT detection", "Image Path", "Launch String", "SHA-256"],
    "sigcheck": ["Path", "Verified", "Publisher", "Date", "SHA256"],
    "memory": ["PID", "Process", "Implanted PE", "Shellcode", "Replaced", "Header mod", "Hooks/patches", "IAT hooks", "Path"],
}

IDENTITY = {
    "live_process": "SHA-256 of the process executable at its current path (hashed now)",
    "live_connection": "SHA-256 of the owning process's executable (hashed now)",
    "vt": "SHA-256 recorded by autorunsc for the entry's image, re-verified by hashing the Image Path now",
    "sig": "SHA-256 recorded by sigcheck, re-verified by hashing the Path now",
    "mem": "SHA-256 of the scanned process's image path (hashed now)",
}

TEXT_REASON = ("Text-module findings are lines of scanner output with no verifiable file identity; the legacy engine cannot "
               "scope them to an exact SHA-256. Use a legacy finding exclusion for a specific line instead.")
MSERT_REASON = "Microsoft Safety Scanner detections come from a core scanner and cannot be suppressed by proposals."

_PH = re.compile(r"\{(\w+)\}")
_PH_PATTERNS = {"count": r"\d+", "hits": r"\d+", "total": r"\d+", "shc": r"\d+", "hooks": r"\d+", "regions": r"\d+",
                "status": r"\S+"}


def compile_template(template):
    """``"Implanted PE in {name}"`` -> regex for ``fullmatch`` (literal text escaped)."""
    out, pos = [], 0
    for m in _PH.finditer(template):
        out.append(re.escape(template[pos:m.start()]))
        out.append(f"(?P<{m.group(1)}>{_PH_PATTERNS.get(m.group(1), '.+')})")
        pos = m.end()
    out.append(re.escape(template[pos:]))
    return re.compile("".join(out), re.S)


class RuleDef:
    __slots__ = ("id", "scope", "family", "module", "modules", "severity", "template", "description", "source",
                 "exceptable", "reason", "constraints", "match", "_rx")

    def __init__(self, id, scope, family, severity, template, description, source, *, module=None, modules=None,
                 exceptable=True, reason="", constraints=None, match=None):
        self.id, self.scope, self.family, self.severity = id, scope, family, severity
        self.template, self.description, self.source = template, description, source
        self.module, self.modules = module, tuple(modules or ((module,) if module else ()))
        self.exceptable, self.reason = exceptable, reason
        self.constraints = constraints or {}
        self.match = match
        self._rx = compile_template(template) if family != "text" else None

    def matches(self, sev, why):
        """True if a legacy ``(sev, why)`` flag was produced by this function rule."""
        if sev != self.severity or not isinstance(why, str):
            return False
        m = self._rx.fullmatch(why)
        if not m:
            return False
        return all(m.group(k) in allowed for k, allowed in self.constraints.items())

    def to_dict(self, active_exceptions=0):
        d = {"id": self.id, "scope": self.scope, "module": self.module, "modules": list(self.modules),
             "severity": self.severity, "description": self.description, "source": self.source, "family": self.family,
             "template": self.template, "exceptable": self.exceptable,
             "not_exceptable_reason": None if self.exceptable else self.reason,
             "identity": IDENTITY.get(self.scope) or IDENTITY.get(self.family), "active_exceptions": active_exceptions}
        if self.match:
            d["match"] = dict(self.match)
        return d


_P, _C, _T = "live_process", "live_connection", "module_table"
_LOLBIN = ("Fires on the launcher's name, not on file identity: an exception for the launcher's hash would "
           "silence the rule for every use of that system binary.")
_CMD = ("Fires on the command line, not on the file: an exception for the interpreter's hash would silence "
        "every obfuscated command it runs.")
_MEM = ("Runtime memory tampering is not a property of the file on disk; a file-hash exception cannot express it safely.")
_MISSING = "The entry points to a missing file, so there is no file identity to verify."
_MASQUERADE = ("A system binary name outside its system location is the masquerading this rule exists to catch; no "
               "legitimate file needs it, so a hash exception would only hide an impostor.")
_TAMPERED = ("A HashMismatch, NotTrusted or Incompatible signature means the file is not what its signer shipped or "
             "chains to an untrusted root; replace or re-sign the file instead of excepting its hash.")
_VT = ("Three or more antivirus engines detect this exact file; a hash exception would silence a multi-engine malware "
       "detection. If you knowingly keep the tool, use a legacy exclusion, which stays visible as an exclusion.")

# Ordered: first match wins (severity + template). Keep in sync with server.py; tests/rules pin parity.
FUNCTION_RULES = (
    RuleDef("proc.system_name_path", _P, "proc", "high", "System process name running from {path}",
            "A Windows system process name runs from outside System32/SysWOW64/WinSxS.", "assess_proc",
            exceptable=False, reason=_MASQUERADE),
    RuleDef("proc.explorer_path", _P, "proc", "high", "explorer.exe running from {path}",
            "explorer.exe runs from somewhere other than C:\\Windows\\explorer.exe.", "assess_proc",
            exceptable=False, reason=_MASQUERADE),
    RuleDef("proc.signature_tampered", _P, "proc", "high", "Signature {status}",
            "Authenticode status HashMismatch, NotTrusted or Incompatible.", "assess_proc",
            constraints={"status": ("HashMismatch", "NotTrusted", "Incompatible")}, exceptable=False, reason=_TAMPERED),
    RuleDef("proc.signature_other", _P, "proc", "low", "Signature {status}",
            "Authenticode status other than Valid, NotSigned or UnknownError (e.g. Revoked).", "assess_proc"),
    RuleDef("proc.unsigned", _P, "proc", "low", "Unsigned binary", "Process executable is not signed.", "assess_proc"),
    RuleDef("proc.staging_folder", _P, "proc", "med", "Runs from a user-writable staging folder",
            "Executable path is in Temp, Downloads, Public, Recycle Bin, AppData\\Roaming root or ProgramData root.",
            "assess_proc"),
    RuleDef("proc.encoded_command", _P, "proc", "high", "Obfuscated or download-and-run command line",
            "Command line contains an encoded command, download cradle or hidden window switch.", "assess_proc",
            exceptable=False, reason=_CMD),
    RuleDef("proc.script_launcher", _P, "proc", "med", "{name} running (common malware launcher)",
            "mshta, wscript, cscript, regsvr32, bitsadmin or certutil is running.", "assess_proc",
            exceptable=False, reason=_LOLBIN),
    RuleDef("proc.unsigned_internet", _P, "proc", "med", "Unsigned process with {count} internet connection(s)",
            "A process with a bad or missing signature has established public connections.", "assess_proc"),
    RuleDef("proc.internet", _P, "proc", "info", "{count} internet connection(s)",
            "Process has established public connections (informational).", "assess_proc"),
    RuleDef("conn.unsigned_listen_all", _C, "conn", "med", "Unsigned process listening on all interfaces",
            "An unsigned process listens on 0.0.0.0 or ::.", "assess_conn"),
    RuleDef("conn.unsigned_internet", _C, "conn", "med", "Unsigned process talking to the internet",
            "An unsigned process has a connection to a public address.", "assess_conn"),
    RuleDef("conn.uncommon_port", _C, "conn", "low", "Uncommon remote port {port}",
            "Public remote port outside the common-port list.", "assess_conn"),
    RuleDef("conn.plain_http", _C, "conn", "info", "Plain HTTP", "Public connection to port 80.", "assess_conn"),
    RuleDef("vt.detected", _T, "vt", "high", "VirusTotal {hits}/{total} engines detect this",
            "Three or more VirusTotal engines detect the autostart image.", "judge_vt", module="autoruns",
            exceptable=False, reason=_VT),
    RuleDef("vt.low_count", _T, "vt", "med", "VirusTotal {hits}/{total} (low count, often a false positive)",
            "One or two VirusTotal engines detect the autostart image.", "judge_vt", module="autoruns"),
    RuleDef("vt.unknown", _T, "vt", "low", "Hash unknown to VirusTotal", "VirusTotal has never seen the hash.",
            "judge_vt", module="autoruns"),
    RuleDef("vt.unsigned", _T, "vt", "low", "Unsigned", "Autostart image is unsigned or not verified.", "judge_vt",
            module="autoruns"),
    RuleDef("vt.missing_file", _T, "vt", "low", "Entry points to a missing file",
            "Autostart entry references a file that does not exist.", "judge_vt", module="autoruns",
            exceptable=False, reason=_MISSING),
    RuleDef("sig.runtime_extracted", _T, "sig", "low", "Runtime-extracted native library (Java/PyInstaller/Node)",
            "Unsigned library in a known runtime-extraction folder.", "staging_grade", module="sigcheck"),
    RuleDef("sig.staging_unsigned", _T, "sig", "med", "Unsigned executable in a staging folder",
            "Unsigned executable in a staging folder.", "staging_grade", module="sigcheck"),
    RuleDef("sig.unsigned", _T, "sig", "low", "Unsigned executable", "Unsigned executable outside staging folders.",
            "staging_grade", module="sigcheck"),
    RuleDef("mem.implanted_pe", _T, "mem", "high", "Implanted PE in {name}",
            "hollows_hunter found an implanted PE.", "hollows_table", module="memory", exceptable=False, reason=_MEM),
    RuleDef("mem.hollowed_module", _T, "mem", "high", "Replaced/hollowed module in {name}",
            "hollows_hunter found a replaced module in a non-JIT process.", "hollows_table", module="memory",
            exceptable=False, reason=_MEM),
    RuleDef("mem.replaced_jit", _T, "mem", "med",
            "Replaced module in {name} (self-modifying runtime such as bun/Electron; verify)",
            "Replaced module in a known JIT/self-modifying runtime.", "hollows_table", module="memory"),
    RuleDef("mem.hook_trampolines", _T, "mem", "low",
            "{shc} small executable page(s) beside {hooks} hook(s) in {name}: hook trampolines (Windhawk-style)",
            "Small private executable pages next to hooks (hook-engine trampolines).", "hollows_table", module="memory"),
    RuleDef("mem.jit_memory", _T, "mem", "low",
            "Executable private memory in {name} (JIT runtime: V8/Chakra/.NET generate code at runtime)",
            "Executable private memory in a JIT runtime.", "hollows_table", module="memory"),
    RuleDef("mem.small_exec_pages", _T, "mem", "med",
            "{shc} small executable page(s) without hooks in {name} (often ATL/runtime thunks; verify the binary's signature)",
            "Small private executable pages without hooks.", "hollows_table", module="memory"),
    RuleDef("mem.shellcode", _T, "mem", "high",
            "Shellcode-like memory in {name} ({regions} large region(s); not a JIT runtime)",
            "Large private executable regions in a non-JIT process.", "hollows_table", module="memory",
            exceptable=False, reason=_MEM),
    RuleDef("mem.pe_header", _T, "mem", "med", "Modified PE header in {name}", "In-memory PE header was modified.",
            "hollows_table", module="memory", exceptable=False, reason=_MEM),
    RuleDef("mem.hooks_only", _T, "mem", "low",
            "Inline/IAT hooks only in {name} (hook injectors like Windhawk cause this)",
            "Only inline/IAT hooks were found.", "hollows_table", module="memory"),
    RuleDef("msert.detection", "module_text", "msert", "high", "Microsoft Safety Scanner detection",
            "A line of the Safety Scanner log reports a detection.", "run_module", modules=MSERT_MODULES,
            exceptable=False, reason=MSERT_REASON),
)
FUNCTION_BY_ID = {r.id: r for r in FUNCTION_RULES}
_BY_FAMILY = {}
for _r in FUNCTION_RULES:
    _BY_FAMILY.setdefault(_r.family, []).append(_r)


def _flag_pair(flag):
    """(sev, why) from a tuple/list flag or a module flag dict."""
    if isinstance(flag, dict):
        return flag.get("sev"), flag.get("why")
    if isinstance(flag, (list, tuple)) and len(flag) >= 2:
        return flag[0], flag[1]
    return None, None


def map_function_flag(family, sev, why):
    """Rule ID of a function-rule flag (families proc, conn, vt, sig, mem, msert) or None."""
    for r in _BY_FAMILY.get(family, ()):
        if r.matches(sev, why):
            return r.id
    return None


def scope_family(scope, module=None):
    if scope == "live_process":
        return "proc"
    if scope == "live_connection":
        return "conn"
    return MODULE_FAMILY.get(module)


def slug(text, n=40):
    s = re.sub(r"[^a-z0-9]+", "_", (text or "").lower()).strip("_")
    return (s[:n].rstrip("_")) or "rule"


def text_rule_id(section_re, line_re, sev, why):
    h = hashlib.sha256("\x1f".join((section_re, line_re, sev, why)).encode("utf-8")).hexdigest()[:6]
    return f"text.{slug(why)}.{h}"


_SRC_CACHE = {}
_SRC_LOCK = threading.Lock()


def _fn_digest(fn):
    with _SRC_LOCK:
        if fn in _SRC_CACHE:
            return _SRC_CACHE[fn]
    try:
        src = inspect.getsource(fn)
    except (OSError, TypeError):
        src = f"<no source: {getattr(fn, '__qualname__', repr(fn))}>"
    d = hashlib.sha256(src.encode("utf-8")).hexdigest()
    with _SRC_LOCK:
        _SRC_CACHE[fn] = d
    return d


class RuleCatalog:
    """Function rules (fixed) + text rules (derived from the legacy ``RULES`` list supplied by the bridge)."""

    def __init__(self, source=None, source_error=None):
        source = source or {}
        self.source_error = source_error
        raw_text = list(source.get("text_rules") or [])
        self.text_rules = []
        self._text_compiled = []
        self.limitations = []
        for t in raw_text:
            try:
                s, l, sev, why = t
                rid = text_rule_id(s, l, sev, why)
                self._text_compiled.append((re.compile(s), re.compile(l), sev, why, rid))
            except (TypeError, ValueError, re.error):
                self.limitations.append("A legacy text rule could not be parsed and is not cataloged.")
                continue
            self.text_rules.append(RuleDef(rid, "module_text", "text", sev, why, why, "RULES", modules=TEXT_MODULES,
                                           exceptable=False, reason=TEXT_REASON, match={"section": s, "line": l}))
        if source_error:
            self.limitations.append(f"Legacy rule source unavailable ({source_error}); text-module rules are not listed "
                                    "and the revision covers only the adapter's built-in function rules.")
        fns = source.get("functions") or {}
        self.source_digest = digest({
            "text_rules": [list(t) for t in raw_text if isinstance(t, (list, tuple))],
            "sev": source.get("sev") or {},
            "functions": {name: _fn_digest(fn) for name, fn in sorted(fns.items())},
            "unavailable": source_error,
        })
        self.rules = list(FUNCTION_RULES) + self.text_rules
        self.by_id = {r.id: r for r in self.rules}

    @classmethod
    def from_bridge(cls, legacy):
        try:
            return cls(legacy.rules_source())
        except Exception as e:  # noqa: BLE001 - UnavailableLegacyBridge raises feature_unavailable
            return cls(None, getattr(e, "message", None) or type(e).__name__)

    def get(self, rule_id):
        return self.by_id.get(rule_id)

    def map_flag(self, scope, flag, *, module=None):
        """Rule ID for a legacy flag: ``(sev, why)``/``[sev, why]`` (live items, table rows) or a module flag dict
        ``{"sev", "why", "section", "text"}``. ``scope`` is live_process | live_connection | module (any module flag,
        then ``module`` is the module id). Returns None for flags the catalog does not know."""
        sev, why = _flag_pair(flag)
        family = scope_family(scope, module)
        if family is None:
            return None
        if family == "text":
            section = flag.get("section", "") if isinstance(flag, dict) else ""
            text = flag.get("text", "") if isinstance(flag, dict) else ""
            return self.map_text(sev, why, section or "", text or "")
        return map_function_flag(family, sev, why)

    def map_text(self, sev, why, section, text):
        """Replays ``flag_text``'s choice (first rule with the highest severity whose section and line regexes match)
        on the stored, stripped line to tell apart rules that share a ``why`` (e.g. "Tampered signature")."""
        cands = [c for c in self._text_compiled if c[2] == sev and c[3] == why]
        if not cands:
            return None
        if len(cands) == 1:
            return cands[0][4]
        best = None
        for s, l, rsev, rwhy, rid in self._text_compiled:
            if s.search(section) and l.search(text) and (best is None or SEV[rsev] > SEV[best[2]]):
                best = (s, l, rsev, rwhy, rid)
        if best is not None and best[2] == sev and best[3] == why:
            return best[4]
        for s, l, rsev, rwhy, rid in cands:
            if s.search(section):
                return rid
        return cands[0][4]
