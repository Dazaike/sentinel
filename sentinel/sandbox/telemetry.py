"""Normalized sandbox telemetry.

A collector hands the service raw dicts; ``normalize`` turns each into a bounded, typed event or rejects it. Every
string field originates from the sample's environment and is untrusted data (never rendered as HTML, never executed).

Raw event shape accepted from a collector::

    {"seq": int (collector sequence, gapless if nothing was lost), "at": "<UTC ISO>",
     "kind": <EVENT_KINDS>, "status": "successful"|"blocked"|"missing"|"inferred",
     "process": {"pid": int, "parent_pid": int|None, "image": str, "created_at": str|None} | None,
     "target": {<category-specific keys, strings/ints>}, "detail": str}

``status``: ``successful`` the operation happened; ``blocked`` the sandbox policy prevented it; ``missing`` the collector
knows an operation occurred but could not capture its details; ``inferred`` derived from other observations, not seen.
"""
import re

from sentinel.foundation.util import iso, parse_iso

EVENT_STATUSES = ("successful", "blocked", "missing", "inferred")
EVENT_KINDS = {
    "process.start": "process", "process.exit": "process",
    "file.create": "file", "file.write": "file", "file.delete": "file", "file.rename": "file",
    "registry.create": "registry", "registry.set": "registry", "registry.delete": "registry",
    "network.attempt": "network", "module.load": "module", "enforcement": "enforcement",
}
CATEGORIES = ("process", "file", "registry", "network", "module", "enforcement")
TARGET_KEYS = {
    "process": {"image", "command_line"},
    "file": {"path", "new_path"},
    "registry": {"key", "value_name"},
    "network": {"protocol", "remote_host", "remote_port", "local_port", "direction"},
    "module": {"path"},
    "enforcement": {"action", "policy", "outcome"},
}
INT_TARGET_KEYS = {"remote_port", "local_port"}
MAX_STR = 1024
MAX_DETAIL = 2048
MAX_EVENTS_PER_COLLECT = 5000
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]")


def _text(v, cap=MAX_STR):
    if not isinstance(v, str):
        return None
    v = _CTRL.sub("", v)
    return v if len(v) <= cap else v[:cap] + "…[truncated]"


def _int(v, lo=0, hi=2 ** 32):
    return v if isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi else None


def _ts(v):
    if not isinstance(v, str) or len(v) > 40:
        return None
    try:
        return iso(parse_iso(v))
    except (ValueError, TypeError, OverflowError):
        return None


def normalize(raw, *, collected_at, collector, collector_version):
    """Return ``(event, None)`` or ``(None, reason)``. ``event`` lacks ``id``/``seq``/``session_id`` (added on insert)."""
    if not isinstance(raw, dict):
        return None, "not_an_object"
    kind = raw.get("kind")
    if kind not in EVENT_KINDS:
        return None, "unknown_kind"
    status = raw.get("status")
    if status not in EVENT_STATUSES:
        return None, "unknown_status"
    category = EVENT_KINDS[kind]
    at = _ts(raw.get("at"))
    proc = None
    rp = raw.get("process")
    if rp is not None:
        if not isinstance(rp, dict) or _int(rp.get("pid")) is None:
            return None, "bad_process"
        proc = {"pid": rp["pid"], "parent_pid": _int(rp.get("parent_pid")), "image": _text(rp.get("image")),
                "created_at": _ts(rp.get("created_at"))}
    target = {}
    rt = raw.get("target") or {}
    if not isinstance(rt, dict):
        return None, "bad_target"
    for k, v in rt.items():
        if k not in TARGET_KEYS[category]:
            continue  # unknown keys are dropped, not trusted
        target[k] = _int(v, 0, 65535) if k in INT_TARGET_KEYS else _text(v)
    ev = {"source_seq": _int(raw.get("seq"), 0, 2 ** 62), "at": at or collected_at,
          "at_quality": "observed" if at else "collected", "collected_at": collected_at,
          "kind": kind, "category": category, "status": status,
          "source": {"collector": collector, "version": collector_version},
          "process": proc, "target": target, "detail": _text(raw.get("detail"), MAX_DETAIL) or "", "untrusted": True}
    return ev, None


PERSISTENCE_KEYS = ("\\currentversion\\run\\", "\\currentversion\\runonce\\", "\\currentcontrolset\\services\\",
                    "\\winlogon\\", "\\image file execution options\\", "\\policies\\explorer\\run\\")
STARTUP_PATHS = ("\\start menu\\programs\\startup\\", "\\windows\\system32\\", "\\windows\\syswow64\\", "\\windows\\tasks\\",
                 "\\system32\\tasks\\")


def is_persistence_write(ev):
    """True for registry writes under autostart keys or file writes to startup/system folders (heuristic, untrusted paths)."""
    if ev["category"] == "registry" and ev["kind"] in ("registry.set", "registry.create"):
        key = (ev["target"].get("key") or "").lower()
        return any(p in key + "\\" for p in PERSISTENCE_KEYS)
    if ev["category"] == "file" and ev["kind"] in ("file.create", "file.write", "file.rename"):
        path = ((ev["target"].get("new_path") or ev["target"].get("path")) or "").lower()
        return any(p in path for p in STARTUP_PATHS)
    return False
