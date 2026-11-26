"""Live-state tools: processes, connections, capture consent, files. Source: one ``/api/live`` snapshot per call.

``level`` in the live snapshot is an int (-1 none, 0 info, 1 low, 2 med, 3 high); it is mapped to the severity string
and never recomputed here. Rule flags are ``heuristic``; Authenticode state and the existence of a process or
connection are ``confirmed`` machine observations.
"""
import ntpath
import os
import re
from datetime import datetime, timezone
from urllib.parse import quote

from . import envelope as E
from .client import SentinelError
from .runtime import tool

CMD_LIST_CAP = 400
BAD_SIG = {"HashMismatch", "NotTrusted", "Incompatible"}
DEVICE_NAMES = {"con", "prn", "aux", "nul", "clock$", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}


# ------------------------------------------------------------------ shared helpers (also used by the other tool modules)

def rank_of(name, default=0):
    return E.LEVEL_RANK.get(name, default) if name else default


def flag_pairs(flags):
    """Live/table flags as ``[(severity, text)]``; tolerates ``[sev, text]`` pairs and ``{"sev", "why"|"text"}`` dicts."""
    out = []
    for f in flags or []:
        if isinstance(f, (list, tuple)) and len(f) >= 2:
            out.append((str(f[0]), str(f[1])))
        elif isinstance(f, dict):
            out.append((str(f.get("sev") or f.get("severity") or "info"), str(f.get("why") or f.get("text") or "")))
    return out


def is_signature_flag(text):
    return text.startswith("Signature ") or text == "Unsigned binary"


def sig_status(p):
    s = p.get("sig")
    return s.get("status") if isinstance(s, dict) else None


def sig_state(p):
    """valid | unsigned | invalid | unknown | pending | n/a. ``pending``: Sentinel has not checked the file yet."""
    if not p.get("path"):
        return "n/a"
    st = sig_status(p)
    if st is None:
        return "pending"
    if st == "Valid":
        return "valid"
    if st == "NotSigned":
        return "unsigned"
    if st in BAD_SIG:
        return "invalid"
    return "unknown" if st == "UnknownError" else st.lower()


def is_unsigned(p):
    """Authenticode status checked and not Valid (pending and path-less system processes do not count)."""
    return sig_status(p) is not None and sig_status(p) != "Valid" and bool(p.get("path"))


def parse_ts(s):
    """ISO timestamp (PowerShell 'o' format, 7 fractional digits) -> aware datetime or None."""
    if not isinstance(s, str) or not s:
        return None
    try:
        s2 = re.sub(r"(\.\d{6})\d+", r"\1", s.strip().replace("Z", "+00:00"))
        d = datetime.fromisoformat(s2)
        return d if d.tzinfo else d.astimezone()
    except ValueError:
        return None


def now():
    return datetime.now(timezone.utc)


def proc_view(p, cmd_cap=CMD_LIST_CAP):
    cmd = p.get("cmd") or ""
    view = {"pid": p.get("pid"), "ppid": p.get("ppid"), "name": p.get("name"), "path": p.get("path"),
            "cmd": cmd if len(cmd) <= cmd_cap else cmd[:cmd_cap] + "...", "start": p.get("start"),
            "cpu_percent": p.get("cpuPct"), "memory_bytes": p.get("mem"), "window_title": p.get("title") or None,
            "signature": {"state": sig_state(p), "status": sig_status(p), "signer": (p.get("sig") or {}).get("signer") or None},
            "external_connections": p.get("ext", 0), "level": E.level_name(p.get("level")),
            "flags": [{"severity": s, "text": t} for s, t in flag_pairs(p.get("flags"))]}
    if p.get("excluded"):
        view["excluded"] = True
    return view


def conn_view(cn):
    return {"pid": cn.get("pid"), "process": cn.get("name"), "proto": cn.get("proto"), "local": f"{cn.get('la')}:{cn.get('lp')}",
            "remote": f"{cn.get('ra')}:{cn.get('rp')}" if cn.get("ra") else None, "remote_host": cn.get("host") or None,
            "state": cn.get("st"), "public": bool(cn.get("public")), "level": E.level_name(cn.get("level")),
            "flags": [{"severity": s, "text": t} for s, t in flag_pairs(cn.get("flags"))]}


def proc_findings(p):
    """One finding per rule flag of a process: signature facts are confirmed, other rule flags heuristic."""
    ref = f"pid:{p.get('pid')}"
    out = []
    for sev, text in flag_pairs(p.get("flags")):
        out.append(E.finding("live.proc", f"{p.get('pid')}|{p.get('start')}|{text}", sev,
                             "confirmed" if is_signature_flag(text) else "heuristic",
                             f"{p.get('name')} (pid {p.get('pid')}): {text}", [ref, *([f"path:{p['path']}"] if p.get("path") else [])]))
    return out


def conn_findings(cn):
    ref = f"pid:{cn.get('pid')}"
    out = []
    for sev, text in flag_pairs(cn.get("flags")):
        key = f"{cn.get('pid')}|{cn.get('proto')}|{cn.get('la')}:{cn.get('lp')}|{cn.get('ra')}:{cn.get('rp')}|{text}"
        out.append(E.finding("live.conn", key, sev, "heuristic",
                             f"{cn.get('name')} (pid {cn.get('pid')}) {cn.get('ra') or cn.get('la')}:{cn.get('rp') or cn.get('lp')}: {text}",
                             [ref, f"remote:{cn.get('ra')}"] if cn.get("ra") else [ref]))
    return out


def by_pid(live):
    return {p["pid"]: p for p in live.get("procs") or [] if isinstance(p, dict) and "pid" in p}


def check_path(path):
    """Absolute local drive path only: refuses relative, UNC, device, stream and reserved-name paths."""
    if not isinstance(path, str) or not path.strip():
        raise SentinelError("validation_failed", "path is required")
    p = path.strip()
    if len(p) > 1024 or "\x00" in p:
        raise SentinelError("validation_failed", "path is too long or contains a NUL character")
    if p.startswith(("\\\\", "//")):
        raise SentinelError("validation_failed", "UNC and device paths are not accepted",
                            hint="Use an absolute local path such as C:\\Users\\me\\file.exe.")
    if not re.match(r"^[A-Za-z]:[\\/]", p):
        raise SentinelError("validation_failed", "path must be absolute and start with a drive letter",
                            hint="Use an absolute local path such as C:\\Users\\me\\file.exe.")
    if ":" in p[2:]:
        raise SentinelError("validation_failed", "alternate data streams and device syntax are not accepted")
    p = ntpath.normpath(p)
    if any(part.split(".")[0].lower() in DEVICE_NAMES for part in p[3:].split("\\") if part):
        raise SentinelError("validation_failed", "reserved device names are not accepted")
    return p


def file_signature(c, path=None, artifact_id=None):
    """Signature observation for a file or None: from the live-process cache, else from static analysis of a registered
    artifact."""
    if artifact_id:
        try:
            st = c.v1("GET", f"/artifacts/{artifact_id}/static")
        except SentinelError as e:
            if e.code == "not_found":
                return None
            raise
        sg = st.get("signature") or {}
        return {"status": sg.get("status"), "signer": sg.get("signer"), "source": "static_analysis", "observed_at": sg.get("observed_at"),
                "artifact_id": artifact_id}
    if not path:
        return None
    low = path.lower()
    for p in (c.live().get("procs") or []):
        if (p.get("path") or "").lower() == low and isinstance(p.get("sig"), dict):
            return {"status": p["sig"].get("status"), "signer": p["sig"].get("signer"), "source": "live_process_signature_cache",
                    "observed_at": None, "pid": p.get("pid")}
    h = c.legacy("GET", "/api/hash?path=" + quote(path, safe="")).get("sha256")
    if h:
        for a in c.v1("GET", "/artifacts", query={"sha256": h, "limit": 1}).get("items") or []:
            return file_signature(c, artifact_id=a["id"])
    return None


# ------------------------------------------------------------------ tools

@tool("get_system_status")
def get_system_status(c):
    live = c.live()
    procs, conns = live.get("procs") or [], live.get("conns") or []
    pl = {n: sum(1 for p in procs if E.level_name(p.get("level")) == n) for n in ("high", "med", "low", "info")}
    cl = {n: sum(1 for x in conns if E.level_name(x.get("level")) == n) for n in ("high", "med", "low", "info")}
    unsigned = sum(1 for p in procs if is_unsigned(p))
    data = {"defender": live.get("defender") or {}, "elevated": bool(live.get("elevated")), "collected_at_epoch": live.get("ts"),
            "live_error": live.get("error"), "signatures_pending": live.get("sigPending", 0),
            "processes": {"total": len(procs), "by_level": pl}, "connections": {"total": len(conns),
                          "public": sum(1 for x in conns if x.get("public")), "by_level": cl},
            "unsigned_processes": unsigned}
    for key, path in (("health", "/health"), ("features", "/features")):
        try:
            r = c.v1("GET", path)
            data[key] = ({"status": r.get("status"), "started_at": r.get("started_at"), "jobs": r.get("jobs")} if key == "health"
                         else {k: {"available": v.get("available"), "enabled": v.get("enabled")} for k, v in (r.get("features") or {}).items()
                               if isinstance(v, dict)})
        except SentinelError:
            data[key] = None
    try:
        pol = c.v1("GET", "/mcp/policy", query={"client": getattr(c, "client_name", None)})
        data["mcp"] = {"enabled": pol.get("enabled"), "profile": pol.get("profile")}
    except SentinelError:
        data["mcp"] = None
    steps = []
    if not live.get("elevated"):
        steps.append("Sentinel is not elevated: autoruns and memory scans return partial results.")
    if pl["high"] or cl["high"]:
        steps.append("Call list_findings with severity=high to see what Sentinel flags.")
    elif pl["med"] or cl["med"]:
        steps.append("Call list_findings to review medium-severity flags.")
    d = data["defender"]
    summary = (f"{len(procs)} processes ({pl['high']} high, {pl['med']} med), {len(conns)} connections ({cl['high']} high, {cl['med']} med), "
               f"{unsigned} unsigned; Defender {'present' if d.get('present') else 'not detected'}"
               + (f", real-time protection {'on' if d.get('rtp') else 'OFF'}" if d.get("present") else ""))
    findings = []
    if d.get("present") and d.get("rtp") is False:
        findings.append(E.finding("live.defender", "rtp-off", "high", "confirmed", "Defender real-time protection is off"))
    return E.ok(summary, data, findings, next_steps=steps)


@tool("list_processes")
def list_processes(c, name_contains: str | None = None, path_contains: str | None = None, min_level: str | None = None,
                   unsigned_only: bool = False, pid: int | None = None, limit: int = E.DEFAULT_LIMIT):
    limit = E.clamp_limit(limit)
    procs = c.live().get("procs") or []
    nc, pc = (name_contains or "").lower(), (path_contains or "").lower()
    floor = rank_of(min_level, -1) if min_level else -1
    out = []
    for p in procs:
        if pid is not None and p.get("pid") != pid:
            continue
        if nc and nc not in (p.get("name") or "").lower():
            continue
        if pc and pc not in (p.get("path") or "").lower():
            continue
        if floor >= 0 and (p.get("level") if isinstance(p.get("level"), int) else -1) < floor:
            continue
        if unsigned_only and not is_unsigned(p):
            continue
        out.append(p)
    out.sort(key=lambda p: (-(p.get("level") if isinstance(p.get("level"), int) else -1), p.get("name") or "", p.get("pid") or 0))
    shown = out[:limit]
    return E.ok(f"{len(out)} matching process(es) of {len(procs)}; showing {len(shown)}, highest risk first",
                {"total_matched": len(out), "items": [proc_view(p) for p in shown]},
                [f for p in shown for f in proc_findings(p) if rank_of(f["severity"]) >= 2][:limit],
                truncated=len(out) > limit,
                next_steps=["get_process for one pid in depth"] if shown else [])


@tool("get_process")
def get_process(c, pid: int):
    live = c.live()
    procs = by_pid(live)
    p = procs.get(pid)
    if p is None:
        return E.error("not_found", f"No live process with pid {pid}", "It may have exited; call list_processes.")
    chain, cur, seen = [], p, {pid}
    started = parse_ts(p.get("start"))
    while cur and len(chain) < 12:
        parent = procs.get(cur.get("ppid"))
        if parent is None or parent["pid"] in seen:
            break
        pstart, cstart = parse_ts(parent.get("start")), parse_ts(cur.get("start"))
        if pstart and cstart and pstart > cstart:  # pid reuse: this is not the real parent
            break
        chain.append(proc_view(parent, 200))
        seen.add(parent["pid"])
        cur = parent
    children = [proc_view(x, 200) for x in procs.values() if x.get("ppid") == pid and x["pid"] != pid
                and not (parse_ts(x.get("start")) and started and parse_ts(x.get("start")) < started)]
    conns = [cn for cn in live.get("conns") or [] if cn.get("pid") == pid]
    findings = proc_findings(p) + [f for cn in conns for f in conn_findings(cn)]
    findings.insert(0, E.finding("live.proc", f"{pid}|{p.get('start')}|exists", "info", "confirmed",
                                 f"{p.get('name')} is running as pid {pid}", [f"pid:{pid}"]))
    data = {"process": proc_view(p, E.STR_CAP), "parent_chain": chain, "children": children[:E.MAX_LIMIT],
            "connections": [conn_view(cn) for cn in conns[:E.MAX_LIMIT]]}
    return E.ok(f"{p.get('name')} pid {pid}: level {E.level_name(p.get('level')) or 'none'}, signature {sig_state(p)}, "
                f"{len(conns)} connection(s), {len(children)} child process(es)", data, findings,
                truncated=len(children) > E.MAX_LIMIT or len(conns) > E.MAX_LIMIT,
                next_steps=["analyze_process_behavior for fixed behavior checks", "build_incident_timeline for a pid timeline"])


@tool("get_process_tree")
def get_process_tree(c, pid: int, depth: int = 3):
    depth = max(1, min(int(depth), 8))
    procs = by_pid(c.live())
    root = procs.get(pid)
    if root is None:
        return E.error("not_found", f"No live process with pid {pid}", "It may have exited; call list_processes.")
    kids = {}
    for p in procs.values():
        if p.get("ppid") != p["pid"]:
            kids.setdefault(p.get("ppid"), []).append(p)
    budget = [E.MAX_LIMIT]

    def node(p, d):
        budget[0] -= 1
        n = proc_view(p, 200)
        n["children"] = []
        if d < depth:
            for ch in sorted(kids.get(p["pid"], []), key=lambda x: x["pid"]):
                pc, cc = parse_ts(p.get("start")), parse_ts(ch.get("start"))
                if pc and cc and cc < pc:  # started before its supposed parent: pid reuse
                    continue
                if budget[0] <= 0:
                    break
                n["children"].append(node(ch, d + 1))
        return n

    ancestors, cur, seen = [], root, {pid}
    while len(ancestors) < depth:
        parent = procs.get(cur.get("ppid"))
        if parent is None or parent["pid"] in seen:
            break
        ancestors.append(proc_view(parent, 200))
        seen.add(parent["pid"])
        cur = parent
    ancestors.reverse()
    tree = node(root, 0)
    return E.ok(f"Process tree of {root.get('name')} pid {pid}: {len(ancestors)} ancestor(s), depth {depth}",
                {"ancestors": ancestors, "tree": tree}, proc_findings(root), truncated=budget[0] <= 0)


@tool("list_connections")
def list_connections(c, pid: int | None = None, remote_contains: str | None = None, public_only: bool = False,
                     state: str | None = None, min_level: str | None = None, limit: int = E.DEFAULT_LIMIT):
    limit = E.clamp_limit(limit)
    conns = c.live().get("conns") or []
    rc, floor = (remote_contains or "").lower(), (rank_of(min_level, -1) if min_level else -1)
    out = []
    for cn in conns:
        if pid is not None and cn.get("pid") != pid:
            continue
        if rc and rc not in f"{cn.get('ra') or ''} {cn.get('host') or ''}".lower():
            continue
        if public_only and not cn.get("public"):
            continue
        if state and (cn.get("st") or "").lower() != state.lower():
            continue
        if floor >= 0 and (cn.get("level") if isinstance(cn.get("level"), int) else -1) < floor:
            continue
        out.append(cn)
    out.sort(key=lambda x: (-(x.get("level") if isinstance(x.get("level"), int) else -1), x.get("pid") or 0))
    shown = out[:limit]
    return E.ok(f"{len(out)} matching connection(s) of {len(conns)}; showing {len(shown)}",
                {"total_matched": len(out), "items": [conn_view(x) for x in shown]},
                [f for x in shown for f in conn_findings(x) if rank_of(f["severity"]) >= 2][:limit], truncated=len(out) > limit)


@tool("list_capture_watch")
def list_capture_watch(c):
    consent = c.live().get("consent") or []
    in_use = [e for e in consent if e.get("inUse")]
    findings = [E.finding("live.consent", f"{e.get('cap')}|{e.get('app')}|{e.get('start')}", "info", "confirmed",
                          f"{e.get('app')} is using {e.get('cap')} right now") for e in in_use]
    return E.ok(f"{len(consent)} capture consent entries, {len(in_use)} in use now",
                {"items": [{"capability": e.get("cap"), "app": e.get("app"), "start": e.get("start"), "stop": e.get("stop"),
                            "in_use": bool(e.get("inUse"))} for e in consent[:E.MAX_LIMIT]]},
                findings, truncated=len(consent) > E.MAX_LIMIT,
                next_steps=["Use get_process or list_processes to inspect the apps that hold the device."] if in_use else [])


@tool("list_unsigned_processes")
def list_unsigned_processes(c, limit: int = E.DEFAULT_LIMIT):
    limit = E.clamp_limit(limit)
    procs = [p for p in c.live().get("procs") or [] if is_unsigned(p)]
    procs.sort(key=lambda p: (-(p.get("level") if isinstance(p.get("level"), int) else -1), p.get("name") or ""))
    shown = procs[:limit]
    return E.ok(f"{len(procs)} running process(es) with a non-Valid Authenticode status; showing {len(shown)}",
                {"total": len(procs), "items": [proc_view(p) for p in shown]},
                [f for p in shown for f in proc_findings(p) if is_signature_flag(f["title"].split(": ", 1)[-1])][:limit],
                truncated=len(procs) > limit,
                next_steps=["Unsigned does not mean malicious; use get_process or analyze_file on the path."] if shown else [])


@tool("get_file_info")
def get_file_info(c, path: str):
    p = check_path(path)
    try:
        st = os.stat(p)
    except OSError as e:
        return E.error("file_unreadable", f"Cannot read {p}: {e.strerror or type(e).__name__}", "Check the path and permissions.")
    if not os.path.isfile(p):
        return E.error("not_a_file", f"{p} is not a regular file")
    h = c.legacy("GET", "/api/hash?path=" + quote(p, safe=""))
    data = {"path": p, "size": st.st_size, "modified": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(timespec="seconds"),
            "sha256": h.get("sha256"), "hash_error": h.get("error"), "artifact": None, "static_summary": None}
    steps = []
    if h.get("sha256"):
        items = c.v1("GET", "/artifacts", query={"sha256": h["sha256"], "limit": 1}).get("items") or []
        if items:
            data["artifact"] = items[0]
            try:
                s = c.v1("GET", f"/artifacts/{items[0]['id']}/static")
                data["static_summary"] = {k: s.get(k) for k in ("status", "format", "signature", "packing", "analyzed_at", "capability_count")}
            except SentinelError as e:
                if e.code != "not_found":
                    raise
                steps.append("analyze_file for static analysis of this artifact")
        else:
            steps.append("analyze_file registers this file and runs static analysis")
    findings = []
    if h.get("sha256"):
        findings.append(E.finding("file.hash", f"{p}|{h['sha256']}", "info", "confirmed", f"SHA-256 of {os.path.basename(p)} is {h['sha256']}", [f"path:{p}"]))
    return E.ok(f"{os.path.basename(p)}: {st.st_size} bytes, sha256 {h.get('sha256') or 'unavailable'}", data, findings, next_steps=steps)


@tool("get_file_signature")
def get_file_signature(c, path: str | None = None, artifact_id: str | None = None):
    if not path and not artifact_id:
        return E.error("validation_failed", "Give path or artifact_id")
    p = check_path(path) if path else None
    sig = file_signature(c, p, artifact_id)
    if sig is None:
        return E.ok("No signature observation is available for this file", {"status": "not_available", "path": p, "artifact_id": artifact_id},
                    next_steps=["analyze_file observes the Authenticode signature during static analysis"])
    st = sig.get("status")
    findings = []
    if st and st != "Valid":
        sev = "med" if st in BAD_SIG else "low"
        findings.append(E.finding("file.signature", f"{p or artifact_id}|{st}", sev, "confirmed", f"Authenticode status is {st}", [f"path:{p}"] if p else []))
    return E.ok(f"Authenticode status {st} (signer: {sig.get('signer') or 'none'}), source {sig['source']}", {"signature": sig, "path": p}, findings)
