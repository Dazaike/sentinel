"""Parent side of the parser worker: build the request, run the isolated process, and validate its output.

The worker is treated as compromised-capable: its JSON is size-capped, parsed without NaN/Infinity, checked against
fixed schemas (types, enums, bounds, string lengths), and every text field is re-sanitized before use.
"""
import json
import re

from sentinel.foundation.errors import ApiError
from sentinel.foundation.schema import validate

from .peparse import DLL_CHARS, ERROR_CODES, FILE_CHARS, LIMITS, MACHINES, PARSER_VERSION, SECTION_CHARS, VERSION_KEYS, sanitize
from .runner import child_env, run_bounded, worker_argv

MAX_OUTPUT = 64 * 1024 * 1024
WORKER_ERRORS = ("bad_request", "short_input", "worker_memory", "worker_error")
PRINTABLE = re.compile(r"^[\x20-\x7e]+$")


class WorkerError(ApiError):
    """Typed parser-worker failure (stored in job.error and on the static run)."""

    def __init__(self, code, message):
        super().__init__(code, message, status=500)


def _s(n):
    return {"type": "string", "maxLength": n}


def _ns(n):
    return {"type": ["string", "null"], "maxLength": n}


INT = {"type": "integer", "minimum": 0}
NINT = {"type": ["integer", "null"], "minimum": 0}
BOOL = {"type": "boolean"}
ENT = {"type": ["number", "null"], "minimum": 0, "maximum": 8}


def _obj(props, nullable=False):
    return {"type": ["object", "null"] if nullable else "object", "required": list(props), "additionalProperties": False,
            "properties": props}


def _enum_list(values, max_items):
    return {"type": "array", "maxItems": max_items, "items": {"enum": sorted(set(values))}}


SECTION_SCHEMA = _obj({"name": _s(64), "virtual_address": INT, "virtual_size": INT, "raw_offset": INT, "raw_size": INT,
                       "entropy": ENT, "characteristics": _enum_list(SECTION_CHARS.values(), 16), "characteristics_raw": INT})
PE_SCHEMA = _obj({
    "pe_type": {"enum": ["PE32", "PE32+"]}, "machine": _s(16), "machine_raw": INT,
    "arch": {"enum": sorted({a for _, a in MACHINES.values()})}, "timestamp": _ns(32), "timestamp_raw": INT,
    "subsystem": _s(40), "subsystem_raw": INT, "is_dll": BOOL,
    "characteristics": _enum_list(FILE_CHARS.values(), 16), "dll_characteristics": _enum_list(DLL_CHARS.values(), 16),
    "entry_point": INT, "entry_section": _ns(64), "image_base": {"type": "string", "pattern": "^0x[0-9a-f]{8,16}$"},
    "size_of_image": INT, "size_of_headers": INT, "checksum": INT, "linker_version": _s(16), "os_version": _s(16),
    "subsystem_version": _s(16), "section_count_declared": INT,
    "sections": {"type": "array", "maxItems": LIMITS["max_sections"], "items": SECTION_SCHEMA},
    "import_count": INT, "import_dll_count": INT, "imports_truncated": BOOL,
    "export_count": INT, "export_count_declared": INT, "export_name": _ns(1200),
    "exports": {"type": "array", "maxItems": LIMITS["max_exports_listed"],
                "items": _obj({"name": _ns(1200), "ordinal": INT, "forwarder": _ns(1200)})},
    "exports_truncated": BOOL,
    "resources": _obj({"count": INT, "types": {"type": "array", "maxItems": LIMITS["max_resources"], "items": _s(600)},
                       "by_type": {"type": "object", "additionalProperties": INT}, "total_size": INT,
                       "version_info": {"type": ["object", "null"], "additionalProperties": _s(300)},
                       "manifest": _obj({"execution_level": _ns(40), "ui_access": {"type": ["boolean", "null"]},
                                         "auto_elevate": BOOL}, nullable=True)}),
    "overlay_size": INT,
    "overlay": _obj({"offset": NINT, "size": INT, "certificate_bytes": INT, "entropy": ENT}),
    "tls": _obj({"present": BOOL, "callbacks": NINT}, nullable=True), "dotnet": BOOL,
    "certificate": _obj({"offset": INT, "size": INT, "in_file": BOOL}, nullable=True),
    "debug": _obj({"pdb": _ns(1100), "entries": INT}),
    "anomalies": {"type": "array", "maxItems": LIMITS["max_anomalies"], "items": _s(400)},
})
DOC_SCHEMA = _obj({
    "v": {"const": 1}, "ok": {"const": True}, "parser_version": {"const": PARSER_VERSION},
    "file": _obj({"size": INT, "entropy": ENT}), "is_mz": BOOL,
    "pe": {"anyOf": [{"type": "null"}, PE_SCHEMA]},
    "pe_error": _obj({"code": {"enum": list(ERROR_CODES)}, "message": _s(300)}, nullable=True),
    "imports": {"type": "array", "maxItems": LIMITS["max_imports"]},
    "strings": {"type": "array"}, "strings_seen": INT, "strings_truncated": BOOL,
})


def _invalid(why):
    raise WorkerError("worker_invalid_output", f"parser worker output failed validation: {why}")


def _clean(v):
    """Re-sanitize every string in validated worker data (idempotent with the worker's own escaping)."""
    if isinstance(v, str):
        return sanitize(v, 1200)
    if isinstance(v, list):
        return [_clean(x) for x in v]
    if isinstance(v, dict):
        return {sanitize(k, 600): _clean(x) for k, x in v.items()}
    return v


def validate_output(doc, *, size, max_strings, max_string_len):
    errs = validate(doc, DOC_SCHEMA)
    if errs:
        _invalid(f"{errs[0]['path']}: {errs[0]['code']}")
    if doc["file"]["size"] != size:
        _invalid("file size mismatch")
    if doc["pe"] is not None and doc["pe_error"] is not None:
        _invalid("both pe and pe_error are set")
    vi = (doc["pe"] or {}).get("resources", {}).get("version_info") or {}
    if any(k not in VERSION_KEYS for k in vi):
        _invalid("unexpected version_info key")
    for it in doc["imports"]:
        if not (isinstance(it, list) and len(it) == 4 and isinstance(it[0], str) and len(it[0]) <= 1200
                and (it[1] is None or (isinstance(it[1], str) and len(it[1]) <= 1200))
                and (it[2] is None or (type(it[2]) is int and 0 <= it[2] <= 0xFFFF))
                and isinstance(it[3], bool) and (it[1] is None) != (it[2] is None)):
            _invalid("malformed import entry")
    strings = doc["strings"]
    if len(strings) > max_strings:
        _invalid("too many strings")
    last = -1
    for it in strings:
        if not (isinstance(it, list) and len(it) == 4 and type(it[0]) is int and it[0] >= last
                and it[1] in ("ascii", "utf16le") and isinstance(it[2], str) and 0 < len(it[2]) <= max_string_len
                and PRINTABLE.match(it[2]) and type(it[3]) is int and it[3] >= len(it[2])):
            _invalid("malformed string entry")
        last = it[0]
    if doc["pe"] is not None:
        doc["pe"] = _clean(doc["pe"])
    doc["imports"] = [[sanitize(d, 300), sanitize(n, 300) if n is not None else None, o, dl] for d, n, o, dl in doc["imports"]]
    return doc


def run_worker(data, *, min_string_len, max_strings, timeout_s, memory_mb, cancel_check=None, runner=run_bounded):
    """Parse ``data`` in the isolated worker. Returns ``(validated doc, limitations)`` or raises ``WorkerError``."""
    limits = {"min_string_len": min_string_len, "max_strings": max_strings}
    header = json.dumps({"v": 1, "size": len(data), "limits": limits}).encode("ascii") + b"\n"
    res = runner(worker_argv(), input_bytes=[header, data], timeout_s=timeout_s, max_stdout=MAX_OUTPUT, env=child_env(),
                 memory_mb=memory_mb, single_process=True, ui_restricted=True, cancel_check=cancel_check)
    if res.timed_out:
        raise WorkerError("worker_timeout", f"the parser worker exceeded {timeout_s} s and was stopped")
    if res.output_exceeded:
        raise WorkerError("worker_output_limit", f"the parser worker's output exceeded {MAX_OUTPUT} bytes and was stopped")
    try:
        doc = json.loads(res.stdout.decode("ascii"), parse_constant=lambda c: _invalid("non-finite number"))
    except (UnicodeDecodeError, ValueError):
        if b"MemoryError" in res.stderr:
            raise WorkerError("worker_memory", f"the parser worker exceeded its {memory_mb} MiB memory limit") from None
        raise WorkerError("worker_failed", f"the parser worker exited with code {res.returncode} without a result") from None
    if isinstance(doc, dict) and doc.get("ok") is False:
        err = doc.get("error") if isinstance(doc.get("error"), dict) else {}
        code = err.get("code") if err.get("code") in WORKER_ERRORS else "worker_failed"
        raise WorkerError(code, sanitize(err.get("message") if isinstance(err.get("message"), str) else "parser worker failed", 200))
    if res.returncode != 0:
        raise WorkerError("worker_failed", f"the parser worker exited with code {res.returncode}")
    doc = validate_output(doc, size=len(data), max_strings=max_strings, max_string_len=LIMITS["max_string_len"])
    limitations = []
    if not res.contained:
        limitations.append("The parser worker ran without job-object containment"
                           + (f" ({sanitize(res.containment_error, 200)})" if res.containment_error else "") + ".")
    return doc, limitations
