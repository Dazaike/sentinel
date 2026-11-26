"""Scan-module tools. Source: ``/api/modules`` and ``/api/module/<id>`` (legacy endpoints).

A module result is ``{status, started, finished, text, flags:[{line,sev,why,section,text}], table:{columns,rows}|None,
error, elevated}``. A module that never ran has status ``idle``: reported as ``not_run``.
"""
import re

from . import envelope as E
from .client import SentinelError
from .runtime import tool
from .tools_live import check_path, file_signature, flag_pairs, is_unsigned, proc_view, rank_of

SECTION_RE = re.compile(r"^=+\s*(.+?)\s*=+$")
NEEDS_ADMIN = {"autoruns", "memory", "msert_quick", "msert_full"}
LINE_CAP = 300
RUN_TIMEOUT_S = 3500


def sections(text):
    """Split module text into ``[(name, [lines])]`` on ``===== NAME =====`` headers (text before the first header is
    section ``""``)."""
    out, name, lines = [], "", []
    for raw in (text or "").splitlines():
        m = SECTION_RE.match(raw.strip())
        if m:
            if name or lines:
                out.append((name, lines))
            name, lines = m.group(1), []
        elif raw.strip():
            lines.append(raw.rstrip()[:LINE_CAP])
    if name or lines:
        out.append((name, lines))
    return out



def not_run(mid):
    return E.ok(f"Module {mid} has never run", {"status": "not_run", "module_id": mid},
                next_steps=[f"run_scan_module with module_id={mid} (it can take minutes)"])


def is_not_run(r):
    return r.get("status") in (None, "idle")


def limitations(mid, r):
    out = []
    if mid in NEEDS_ADMIN and not r.get("elevated") and not is_not_run(r):
        out.append("Sentinel is not elevated; results are partial")
    if r.get("status") == "running":
        out.append("The module is still running; this is a partial result")
    if r.get("error"):
        out.append(f"The module reported an error: {r['error']}")
    return out


def flag_entries(r, floor, limit):
    """Module flags at or above ``floor`` severity, highest first -> (entries, total_matched)."""
    fl = [f for f in r.get("flags") or [] if isinstance(f, dict) and rank_of(f.get("sev")) >= floor]
    fl.sort(key=lambda f: (-rank_of(f.get("sev")), f.get("line") or 0))
    return fl[:limit], len(fl)


def module_findings(mid, flags):
    return [E.finding(f"module:{mid}", f"{f.get('line')}|{f.get('why')}|{f.get('text')}", f.get("sev") or "info", "heuristic",
                      f"{f.get('why')}: {f.get('text')}", [f"module:{mid}", *([f"section:{f['section']}"] if f.get("section") else [])])
            for f in flags]


def table_view(r, limit, floor=-1):
    t = r.get("table")
    if not isinstance(t, dict):
        return None
    cols = t.get("columns") or t.get("cols") or []
    rows = [x for x in t.get("rows") or [] if isinstance(x, dict) and (x.get("level") if isinstance(x.get("level"), int) else -1) >= floor]
    return {"columns": cols, "total_rows": len(rows),
            "rows": [{"cells": [str(v)[:LINE_CAP] for v in x.get("cells") or []], "level": E.level_name(x.get("level")),
                      "flags": [{"severity": s, "text": t2} for s, t2 in flag_pairs(x.get("flags"))]} for x in rows[:limit]]}


def scan_data(mid, r, floor, limit, section=None):
    flags, total = flag_entries(r, floor, limit)
    secs = sections(r.get("text"))
    data = {"module_id": mid, "status": r.get("status"), "started": r.get("started"), "finished": r.get("finished"),
            "ran_elevated": r.get("elevated"), "error": r.get("error"), "counts": r.get("counts"),
            "flags_matched": total, "flags": [{"severity": f.get("sev"), "why": f.get("why"), "section": f.get("section"),
                                               "text": f.get("text")} for f in flags],
            "sections": [{"name": n, "line_count": len(ls)} for n, ls in secs], "table": table_view(r, limit),
            "limitations": limitations(mid, r)}
    if section:
        want = section.lower()
        data["section_lines"] = {n: ls[:limit * 4] for n, ls in secs if want in n.lower()}
    return data, flags, total


@tool("list_scan_modules")
def list_scan_modules(c):
    mods = c.modules()
    items = [{"id": m.get("id"), "name": m.get("name"), "description": m.get("desc"), "needs_admin": bool(m.get("admin")),
              "status": "not_run" if m.get("status") == "idle" else m.get("status"), "started": m.get("started"),
              "finished": m.get("finished"), "counts": m.get("counts"), "error": m.get("error"), "ran_elevated": m.get("ranElevated")}
             for m in mods]
    ran = sum(1 for m in items if m["status"] not in ("not_run", None))
    return E.ok(f"{len(items)} scan modules, {ran} with results", {"items": items},
                next_steps=["get_scan_result for a module that has results", "run_scan_module for one that has not run"])


@tool("get_scan_result")
def get_scan_result(c, module_id: str, min_severity: str | None = None, limit: int = E.DEFAULT_LIMIT, section: str | None = None):
    limit = E.clamp_limit(limit)
    try:
        r = c.module(module_id)
    except SentinelError as e:
        if e.status == 404 or e.code == "not_found":
            ids = ", ".join(m.get("id", "") for m in c.modules())
            return E.error("not_found", f"No scan module {module_id!r}", f"Valid ids: {ids}")
        raise
    if is_not_run(r):
        return not_run(module_id)
    data, flags, total = scan_data(module_id, r, rank_of(min_severity, 0) if min_severity else 0, limit, section)
    return E.ok(f"{module_id}: {r.get('status')}, {total} flag(s) at or above {min_severity or 'info'}", data, module_findings(module_id, flags),
                truncated=total > limit, next_steps=["Pass section=<name> to read the text of one section"])


def section_lines(r, wanted, limit):
    """Lines of the sections whose name contains any of ``wanted`` (case-insensitive) -> ({name: lines}, truncated)."""
    out, cut = {}, False
    for n, ls in sections(r.get("text")):
        if any(w in n.upper() for w in wanted):
            out[n] = ls[:limit]
            cut = cut or len(ls) > limit
    return out, cut


def flags_in_sections(r, wanted, floor=0):
    return [f for f in r.get("flags") or [] if isinstance(f, dict) and any(w in (f.get("section") or "").upper() for w in wanted)
            and rank_of(f.get("sev")) >= floor]


@tool("get_persistence")
def get_persistence(c, limit: int = E.DEFAULT_LIMIT):
    limit = E.clamp_limit(limit)
    r = c.module("persistence")
    if is_not_run(r):
        return not_run("persistence")
    lines, cut = section_lines(r, [""], limit * 2)  # every section
    flags, total = flag_entries(r, 0, limit)
    data = {"status": r.get("status"), "finished": r.get("finished"), "sections": lines, "flags_matched": total,
            "flags": [{"severity": f.get("sev"), "why": f.get("why"), "section": f.get("section"), "text": f.get("text")} for f in flags],
            "limitations": limitations("persistence", r)}
    return E.ok(f"Persistence scan: {len(lines)} section(s), {total} flag(s)", data, module_findings("persistence", flags),
                truncated=cut or total > limit)


@tool("get_scheduled_tasks")
def get_scheduled_tasks(c, limit: int = E.DEFAULT_LIMIT):
    limit = E.clamp_limit(limit)
    r = c.module("tasks")
    if is_not_run(r):
        return not_run("tasks")
    want = ["SCHEDULED TASKS", "MICROSOFT-PATH TASKS"]
    lines, cut = section_lines(r, want, limit * 2)
    flags = sorted(flags_in_sections(r, want), key=lambda f: -rank_of(f.get("sev")))
    shown = flags[:limit]
    data = {"status": r.get("status"), "finished": r.get("finished"), "sections": lines, "flags_matched": len(flags),
            "flags": [{"severity": f.get("sev"), "why": f.get("why"), "text": f.get("text")} for f in shown],
            "limitations": limitations("tasks", r)}
    return E.ok(f"Scheduled tasks: {sum(len(v) for v in lines.values())} line(s), {len(flags)} flag(s)", data, module_findings("tasks", shown),
                truncated=cut or len(flags) > limit)


@tool("get_startup_entries")
def get_startup_entries(c, limit: int = E.DEFAULT_LIMIT):
    limit = E.clamp_limit(limit)
    auto, pers = c.module("autoruns"), c.module("persistence")
    data, findings, cut, steps = {}, [], False, []
    if is_not_run(auto):
        data["autoruns"] = {"status": "not_run"}
        steps.append("run_scan_module with module_id=autoruns for the signed autostart table (needs an elevated Sentinel)")
    else:
        data["autoruns"] = {"status": auto.get("status"), "table": table_view(auto, limit), "limitations": limitations("autoruns", auto)}
        flags, total = flag_entries(auto, 0, limit)
        findings += module_findings("autoruns", flags)
        cut = cut or total > limit or (data["autoruns"]["table"] or {}).get("total_rows", 0) > limit
    want = ["RUN KEYS", "STARTUP FOLDERS", "WINLOGON"]
    if is_not_run(pers):
        data["persistence"] = {"status": "not_run"}
        steps.append("run_scan_module with module_id=persistence")
    else:
        lines, c2 = section_lines(pers, want, limit * 2)
        sec_flags = sorted(flags_in_sections(pers, want), key=lambda f: -rank_of(f.get("sev")))[:limit]
        data["persistence"] = {"status": pers.get("status"), "sections": lines,
                               "flags": [{"severity": f.get("sev"), "why": f.get("why"), "text": f.get("text")} for f in sec_flags]}
        findings += module_findings("persistence", sec_flags)
        cut = cut or c2
    return E.ok("Startup entries from the autoruns table and persistence startup sections", data, findings, truncated=cut, next_steps=steps)


@tool("list_unsigned_executables")
def list_unsigned_executables(c, limit: int = E.DEFAULT_LIMIT):
    limit = E.clamp_limit(limit)
    sc = c.module("sigcheck")
    procs = [p for p in c.live().get("procs") or [] if is_unsigned(p)]
    data, steps = {"unsigned_processes": {"total": len(procs), "items": [proc_view(p) for p in procs[:limit]]}}, []
    findings = []
    if is_not_run(sc):
        data["sigcheck"] = {"status": "not_run"}
        steps.append("run_scan_module with module_id=sigcheck scans user-writable folders for unsigned executables (slow)")
    else:
        data["sigcheck"] = {"status": sc.get("status"), "table": table_view(sc, limit), "limitations": limitations("sigcheck", sc)}
        flags, _ = flag_entries(sc, 1, limit)
        findings += module_findings("sigcheck", flags)
    rows = (data["sigcheck"].get("table") or {}).get("total_rows", 0)
    return E.ok(f"{rows} unsigned executable(s) on disk (sigcheck), {len(procs)} unsigned running process(es)", data, findings,
                truncated=len(procs) > limit or rows > limit, next_steps=steps)


@tool("get_certificates")
def get_certificates(c, scope: str = "file", path: str | None = None, artifact_id: str | None = None, limit: int = E.DEFAULT_LIMIT):
    limit = E.clamp_limit(limit)
    if scope == "system_roots":
        r = c.module("network")
        if is_not_run(r):
            return not_run("network")
        lines, cut = section_lines(r, ["ROOT CERTS"], limit)
        flags = flags_in_sections(r, ["ROOT CERTS"])
        return E.ok(f"Root certificates outside the Microsoft trusted root program: {sum(len(v) for v in lines.values())} line(s)",
                    {"sections": lines, "flags": [{"severity": f.get("sev"), "why": f.get("why"), "text": f.get("text")} for f in flags[:limit]],
                     "limitations": limitations("network", r)}, module_findings("network", flags[:limit]), truncated=cut)
    if scope != "file":
        return E.error("validation_failed", "scope must be 'file' or 'system_roots'")
    if not path and not artifact_id:
        return E.error("validation_failed", "scope=file needs path or artifact_id")
    p = check_path(path) if path else None
    sig = file_signature(c, p, artifact_id)
    if sig is None:
        return E.ok("No certificate information is available for this file", {"status": "not_available"},
                    next_steps=["analyze_file observes the Authenticode signature during static analysis"])
    return E.ok(f"Signer {sig.get('signer') or 'none'}, status {sig.get('status')}",
                {"signature": sig, "limitations": ["Sentinel records signer and status only, not the full certificate chain."]})


# ------------------------------------------------------------------ running modules (investigation tier)

def run_module(c, mid, tool_name):
    mods = {m.get("id"): m for m in c.modules()}
    if mid not in mods:
        return E.error("not_found", f"No scan module {mid!r}", "Valid ids: " + ", ".join(mods))
    try:
        c.legacy("POST", f"/api/run/{mid}", {})
    except SentinelError as e:
        if e.status != 409:  # 409: already running -> just wait for it
            raise
    c.report(None, f"module {mid} started")
    r = c.wait_module(mid, RUN_TIMEOUT_S)
    data, flags, total = scan_data(mid, r, 0, 20)
    steps = [f"get_scan_result with module_id={mid} for the full result"]
    if r.get("status") == "error":
        return E.error("module_failed", r.get("error") or f"Module {mid} failed", "Check limitations; some modules need an elevated Sentinel.")
    return E.ok(f"{mid} finished: {total} flag(s)", data, module_findings(mid, flags), truncated=total > 20, next_steps=steps)


@tool("run_scan_module")
def run_scan_module(c, module_id: str):
    return run_module(c, module_id, "run_scan_module")


@tool("memory_scan")
def memory_scan(c):
    return run_module(c, "memory", "memory_scan")
