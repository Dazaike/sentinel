"""Remediation tools (tier 3). The runtime only calls these after a person approved the exact call in Sentinel
(pending approval consumed once); the checks here are the last line of defense against hitting the wrong process.
"""
import os

from . import envelope as E
from .runtime import tool
from .tools_live import by_pid, parse_ts

PROTECTED_NAMES = {"system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe"}
EXCL_KINDS = ("process", "ip", "host", "port", "finding")


def same_start(a, b):
    """Process creation times match (string equality, else equal parsed instants)."""
    if a == b:
        return True
    pa, pb = parse_ts(a), parse_ts(b)
    return bool(pa and pb and pa == pb)


def chain_pids(procs, pid):
    out, cur = [], procs.get(pid)
    while cur and cur["pid"] not in out and len(out) < 20:
        out.append(cur["pid"])
        cur = procs.get(cur.get("ppid"))
    return out


def protected_reason(c, live, procs, p):
    if p["pid"] <= 4:
        return "pid 0-4 is the Windows kernel"
    if (p.get("name") or "").lower() in PROTECTED_NAMES:
        return f"{p.get('name')} is a critical Windows process"
    server = {cn["pid"] for cn in live.get("conns") or [] if cn.get("st") == "Listen" and cn.get("lp") == c.port}
    for spid in server:
        if p["pid"] in chain_pids(procs, spid):
            return "this is Sentinel's server process or one of its ancestors"
    if p["pid"] == os.getpid():
        return "this is the MCP server process itself"
    return None


@tool("terminate_process")
def terminate_process(c, pid: int, start: str, reason: str):
    if not reason or not reason.strip():
        return E.error("validation_failed", "reason is required: say why this process must be terminated")
    live = c.live()
    procs = by_pid(live)
    p = procs.get(pid)
    if p is None or not same_start(p.get("start"), start):
        return E.error("process_not_found", f"No running process has pid {pid} with start time {start}",
                       "The pid may have exited or been reused; re-read it with get_process and ask for a new approval.")
    why = protected_reason(c, live, procs, p)
    if why:
        return E.error("protected_process", f"Refusing to terminate pid {pid} ({p.get('name')}): {why}.")
    res = c.legacy("POST", "/api/kill", {"pid": pid})
    gone = False
    attempts, pause = c.KILL_POLL
    for _ in range(attempts):  # Sentinel's process list refreshes every few seconds
        c._sleep(pause)
        now_procs = by_pid(c.live())
        cur = now_procs.get(pid)
        if cur is None or not same_start(cur.get("start"), start):
            gone = True
            break
    data = {"pid": pid, "name": p.get("name"), "path": p.get("path"), "start": start, "reason": reason, "taskkill_ok": bool(res.get("ok")),
            "taskkill_message": res.get("msg"), "terminated": gone,
            "note": None if gone else "The process still appears in Sentinel's latest snapshot; check list_processes in a few seconds."}
    if not res.get("ok"):
        return E.error("terminate_failed", f"taskkill failed for pid {pid}: {res.get('msg') or 'no message'}", "The process may need elevation to terminate.")
    return E.ok(f"{p.get('name')} (pid {pid}) " + ("terminated" if gone else "was sent a kill request but is still listed"), data,
                [E.finding("remediation", f"terminate|{pid}|{start}", "info", "confirmed",
                           f"{p.get('name')} (pid {pid}) terminated" if gone else f"kill sent to {p.get('name')} (pid {pid})", [f"pid:{pid}"])],
                next_steps=["Delete or quarantine the file manually if it is malicious; Sentinel has no tool for that."] if gone else [])


@tool("add_exclusion")
def add_exclusion(c, kind: str, value: str, note: str = "", module: str | None = None):
    if kind not in EXCL_KINDS:
        return E.error("validation_failed", f"kind must be one of {', '.join(EXCL_KINDS)}")
    if not value or not value.strip():
        return E.error("validation_failed", "value is required")
    if kind == "finding" and not module:
        return E.error("validation_failed", "kind=finding needs module")
    body = {"kind": kind, "value": value.strip(), "note": note, **({"module": module} if module else {})}
    r = c.legacy("POST", "/api/exclusions", body)
    ex = r.get("exclusion") or {}
    return E.ok(f"Excluded {kind} {value} (id {ex.get('id')}); matching items are no longer graded", {"exclusion": ex},
                [E.finding("remediation", f"exclusion|{ex.get('id')}", "info", "confirmed", f"Exclusion added for {kind} {value}", [f"exclusion:{ex.get('id')}"])],
                next_steps=["Remove it with remove_exclusion if it was a mistake."])


@tool("remove_exclusion")
def remove_exclusion(c, id: str):
    current = c.legacy("GET", "/api/exclusions")
    if not any(isinstance(e, dict) and e.get("id") == id for e in current):
        return E.error("not_found", f"No exclusion with id {id}", "Exclusion ids are shown by add_exclusion and in Sentinel's exclusion list.")
    c.legacy("POST", "/api/exclusions/delete", {"id": id})
    return E.ok(f"Removed exclusion {id}; matching items are graded again", {"removed": id})
