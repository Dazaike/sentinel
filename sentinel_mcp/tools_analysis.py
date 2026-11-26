"""Static/deep/intel tools and the higher-level analysis tools (findings, summaries, timelines, correlation, behavior
assessment, evidence package, remediation advice). Everything here is read-only except the long-running analysis
tools; severity and scoring come from Sentinel, never from this module.
"""
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone

from . import envelope as E
from .client import SentinelError
from .runtime import tool
from .tools_investigation import budget, ident, job_failure, job_view, listing, page_q, research_findings
from .tools_live import by_pid, check_path, conn_findings, flag_pairs, now, parse_ts, proc_findings, rank_of, sig_state
from .tools_modules import is_not_run, sections

OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe", "visio.exe"}
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "iexplore.exe", "opera.exe", "vivaldi.exe"}
PDF = {"acrord32.exe", "acrobat.exe", "foxitreader.exe", "sumatrapdf.exe", "foxitpdfreader.exe"}
SPAWN_SUSPECT = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"}
LOLBINS = SPAWN_SUSPECT | {"certutil.exe", "bitsadmin.exe", "installutil.exe", "msbuild.exe", "regasm.exe", "regsvcs.exe", "wmic.exe", "cmstp.exe"}
SCRIPT_HOSTS = {"wscript.exe", "cscript.exe", "mshta.exe", "powershell.exe", "pwsh.exe", "cmd.exe"}
STAGING_PATH = re.compile(r"\\(temp|tmp|downloads)\\|\\users\\public\\|\\appdata\\|\\programdata\\|\\windows\\temp\\", re.I)
PATH_RE = re.compile(r"[A-Za-z]:\\[^\"|<>*?\r\n]{3,260}")
SHA_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
HEURISTIC_EVIDENCE = ("static.capabilities", "observation.search_hit", "observation.search_summary", "rules.", "history.baseline_diff",
                      "deep.comparison", "ai.", "review.")
NOT_A_VERDICT = ("This assessment is a set of fixed heuristic checks over data Sentinel observed. It is not a verdict: benign software can trip "
                 "checks and malware can pass them. Confirm with analyze_file, intelligence lookups and a person's judgment.")


def utc_iso(ts):
    d = parse_ts(ts) if isinstance(ts, str) else ts
    return d.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z") if d else None


def evidence_basis(ev):
    tc = ev.get("trust_class")
    if tc == "external_claim":
        return "external_claim"
    if tc == "machine_observation" and not str(ev.get("kind") or "").startswith(HEURISTIC_EVIDENCE):
        return "confirmed"
    return "heuristic"


def all_evidence(c, investigation_id, cap=1000):
    """Every evidence row of an investigation (up to ``cap``) -> (rows, total)."""
    rows, offset, total = [], 0, 0
    while offset < cap:
        page = c.v1("GET", f"/investigations/{investigation_id}/evidence", query={"limit": 200, "offset": offset})
        items = page.get("items") or []
        total = (page.get("page") or {}).get("total") or len(items)
        rows += items
        offset += len(items)
        if not items or offset >= total:
            break
    return rows[:cap], total


def subject_seed(c, investigation_id):
    """pid / path / sha256 / remote of an investigation's target, read from its snapshot evidence."""
    inv = c.v1("GET", f"/investigations/{investigation_id}")
    t = inv.get("target") or {}
    rec = ((inv.get("snapshot") or {}).get("data") or {}).get("record") or {}
    seed = {"type": t.get("type"), "label": t.get("label"), "pid": rec.get("pid"), "path": rec.get("path"), "sha256": None, "remote": rec.get("ra"),
            "start": rec.get("start")}
    if t.get("type") == "artifact" and t.get("id"):
        try:
            art = c.v1("GET", f"/artifacts/{ident(t['id'], 'artifact')}")
            seed.update(path=art.get("path"), sha256=art.get("sha256"))
        except SentinelError:
            pass
    return inv, seed


# ------------------------------------------------------------------ static / deep / intel

def static_view(s, limit=20):
    sig = s.get("signature") or {}
    pack = s.get("packing") or {}
    return {"artifact_id": s.get("artifact_id"), "sha256": s.get("sha256"), "level": s.get("level"), "status": s.get("status"),
            "format": s.get("format"), "file": s.get("file"), "pe": s.get("pe"), "signature": sig, "packing": pack,
            "imports_summary": s.get("imports_summary"), "strings_summary": s.get("strings_summary"),
            "indicators": (s.get("indicators") or [])[:limit], "indicators_truncated": bool(s.get("indicators_truncated")) or len(s.get("indicators") or []) > limit,
            "capability_count": s.get("capability_count"), "tools": s.get("tools"), "error": s.get("error"), "analyzed_at": s.get("analyzed_at"),
            "limitations": s.get("limitations")}


def static_findings(s):
    ref = [f"artifact:{s.get('artifact_id')}", f"sha256:{s.get('sha256')}"]
    out = []
    sig = s.get("signature") or {}
    if sig.get("status") and sig["status"] != "Valid":
        out.append(E.finding("static.signature", f"{s.get('sha256')}|{sig['status']}", "low", "confirmed",
                             f"Authenticode status is {sig['status']}", ref))
    pack = s.get("packing") or {}
    if pack.get("suspected"):
        out.append(E.finding("static.packing", f"{s.get('sha256')}|packed", "med", "heuristic",
                             f"Possibly packed or obfuscated (confidence {pack.get('confidence')}): {'; '.join(pack.get('reasons') or [])[:300]}", ref))
    return out


def static_not_found(e, what):
    if e.code == "not_found":
        return E.error("not_found", f"{what} not found. Either the artifact id is wrong or it has not been analyzed.",
                       "Run analyze_file first, or check list_artifacts.")
    raise e


@tool("get_static_analysis")
def get_static_analysis(c, artifact_id: str, section: str = "summary", q: str | None = None, limit: int = E.DEFAULT_LIMIT, offset: int = 0,
                        kind: str | None = None, category: str | None = None):
    aid = ident(artifact_id, "artifact_id")
    if section not in ("summary", "strings", "imports", "capabilities"):
        return E.error("validation_failed", "section must be summary, strings, imports or capabilities")
    try:
        if section == "summary":
            s = c.v1("GET", f"/artifacts/{aid}/static")
            return E.ok(f"Static analysis of {s.get('sha256')}: {s.get('status')}, format {s.get('format')}", static_view(s, E.clamp_limit(limit)),
                        static_findings(s), next_steps=["get_static_analysis with section=strings|imports|capabilities for detail"])
        query = page_q(limit, offset, q=q)
        if section == "strings":
            query["kind"] = kind
        if section == "capabilities":
            query["category"] = category
        query = {k: v for k, v in query.items() if v is not None}
        r = c.v1("GET", f"/artifacts/{aid}/{section}", query=query)
    except SentinelError as e:
        return static_not_found(e, "Static analysis")
    env = listing(section, r, query, ["Strings and imports are observations; capabilities are inferred (heuristic)."])
    if section == "capabilities":
        env["findings"] = [E.finding("static.capability", f"{artifact_id}|{i.get('category')}|{i.get('name') or i.get('id')}", "info", "heuristic",
                                     f"Capability {i.get('category')}: {i.get('name') or i.get('description') or ''} ({i.get('basis')})", [f"artifact:{artifact_id}"])
                           for i in (r.get("items") or [])[:20] if isinstance(i, dict)]
    return env


@tool("list_functions")
def list_functions(c, artifact_id: str, q: str | None = None, capability: str | None = None, limit: int = E.DEFAULT_LIMIT, offset: int = 0):
    query = page_q(limit, offset, q=q, capability=capability)
    try:
        r = c.v1("GET", f"/artifacts/{ident(artifact_id, 'artifact_id')}/functions", query=query)
    except SentinelError as e:
        return static_not_found(e, "Decompilation")
    return listing("function(s)", r, query, ["decompile_artifact must have run first."])


@tool("analyze_file")
def analyze_file(c, path: str | None = None, artifact_id: str | None = None, level: str = "basic", investigation_id: str | None = None):
    if not path and not artifact_id:
        return E.error("validation_failed", "Give path or artifact_id")
    if level not in ("basic", "advanced"):
        return E.error("validation_failed", "level must be basic or advanced")
    if artifact_id:
        aid = ident(artifact_id, "artifact_id")
    else:
        aid = c.v1("POST", "/artifacts", {"path": check_path(path)})["id"]
    c.report(0.0, "registered")
    body = {"artifact_id": aid, "level": level, **({"investigation_id": investigation_id} if investigation_id else {})}
    resp = c.v1("POST", "/analysis/static", body)
    job = c.wait_job(resp["job"], budget("analyze_file"))
    bad = job_failure(job, "Static analysis")
    if bad:
        return bad
    s = c.v1("GET", f"/artifacts/{aid}/static")
    data = static_view(s)
    data["job"] = job_view(job)
    return E.ok(f"Static analysis {job.get('state')} for {s.get('sha256')}: format {s.get('format')}, {s.get('capability_count')} capability(ies)", data,
                static_findings(s), truncated=data["indicators_truncated"],
                next_steps=["get_static_analysis for strings, imports and capabilities", "lookup_virustotal for the hash (a person must approve)"])


@tool("decompile_artifact")
def decompile_artifact(c, artifact_id: str, max_functions: int | None = None, investigation_id: str | None = None):
    aid = ident(artifact_id, "artifact_id")
    body = {"artifact_id": aid, **({"max_functions": max_functions} if max_functions else {}),
            **({"investigation_id": investigation_id} if investigation_id else {})}
    resp = c.v1("POST", "/analysis/decompile", body)
    job = c.wait_job(resp["job"], budget("decompile_artifact"))
    bad = job_failure(job, "Decompilation")
    if bad:
        return bad
    fn = c.v1("GET", f"/artifacts/{aid}/functions", query={"limit": 20})
    return E.ok(f"Decompilation {job.get('state')}: {(fn.get('page') or {}).get('total')} function(s)", {"job": job_view(job), "functions": fn},
                truncated=bool(fn.get("truncated")), next_steps=["list_functions with q= or capability= to search"])


@tool("lookup_virustotal")
def lookup_virustotal(c, indicators: list[dict[str, str]], investigation_id: str | None = None, approval_id: str | None = None):
    providers = [p["id"] for p in c.v1("GET", "/intelligence/providers").get("items") or []
                 if "virustotal" in str(p.get("id")) and p.get("locality") == "remote" and p.get("enabled")]
    if not providers:
        return E.error("provider_unavailable", "VirusTotal is not enabled in Sentinel",
                       "A person can enable it and add an API key under Sentinel -> Settings -> Intelligence.")
    body = {"indicators": indicators, "providers": providers, **({"investigation_id": investigation_id} if investigation_id else {}),
            **({"approval_id": approval_id} if approval_id else {})}
    try:
        resp = c.v1("POST", "/analysis/research", body)
    except SentinelError as e:
        if e.code == "feature_unavailable":
            return E.error("outbound_disabled", e.message, "Enable outbound network access in Sentinel -> Settings -> Network.")
        raise
    job = c.wait_job(resp["job"], budget("lookup_virustotal"))
    bad = job_failure(job, "Lookup")
    if bad:
        return bad
    r = c.v1("GET", f"/analysis/research/{resp['research_id']}")
    return E.ok(f"VirusTotal lookup {r.get('status')}: {len(r.get('items') or [])} result(s). These are external claims.", r,
                research_findings(resp["research_id"], r), next_steps=["A provider verdict is a third-party claim; weigh it against local observations."])


# ------------------------------------------------------------------ findings aggregation

class Item:
    """One finding plus the correlation keys it carries."""
    __slots__ = ("source", "finding", "keys")

    def __init__(self, source, finding, keys=()):
        self.source, self.finding, self.keys = source, finding, set(keys)
        finding["refs"] = [f"source:{source}", *finding["refs"]]


def ancestry(procs, p, limit=12):
    out, cur, seen = [], p, {p["pid"]}
    while len(out) < limit:
        parent = procs.get(cur.get("ppid"))
        if parent is None or parent["pid"] in seen:
            break
        ps, cs = parse_ts(parent.get("start")), parse_ts(cur.get("start"))
        if ps and cs and ps > cs:
            break
        out.append(parent)
        seen.add(parent["pid"])
        cur = parent
    return out


def row_keys(row):
    """Correlation keys found in a table row: paths and sha256 values."""
    keys = set()
    for cell in row.get("cells") or []:
        s = str(cell)
        keys.update(("sha256", h.lower()) for h in SHA_RE.findall(s))
        keys.update(("path", m.lower().rstrip(" .,;")) for m in PATH_RE.findall(s))
    return keys


def gather(c, floor=0, with_modules=True):
    """All current findings -> (items, live, module_results). ``floor`` is the minimum severity rank."""
    live = c.live()
    procs = by_pid(live)
    conns = live.get("conns") or []
    items = []
    for p in procs.values():
        fl = proc_findings(p)
        if not fl:
            continue
        keys = {("pid_or_ancestry", f"pid:{p['pid']}")}
        keys.update(("pid_or_ancestry", f"pid:{a['pid']}") for a in ancestry(procs, p))
        if p.get("path"):
            keys.add(("path", p["path"].lower()))
        signer = (p.get("sig") or {}).get("signer")
        if signer:
            keys.add(("signer", signer.lower()))
        for cn in conns:
            if cn.get("pid") == p["pid"] and cn.get("ra") and cn.get("public"):
                keys.add(("remote_host_or_ip", cn["ra"]))
                if cn.get("host"):
                    keys.add(("remote_host_or_ip", cn["host"].lower()))
        items += [Item("live.proc", f, keys) for f in fl]
    for cn in conns:
        fl = conn_findings(cn)
        if not fl:
            continue
        proc = procs.get(cn.get("pid"))
        keys = {("pid_or_ancestry", f"pid:{cn.get('pid')}")}
        if proc:
            keys.update(("pid_or_ancestry", f"pid:{a['pid']}") for a in ancestry(procs, proc))
            if proc.get("path"):
                keys.add(("path", proc["path"].lower()))
        if cn.get("ra"):
            keys.add(("remote_host_or_ip", cn["ra"]))
            if cn.get("host"):
                keys.add(("remote_host_or_ip", cn["host"].lower()))
        items += [Item("live.conn", f, keys) for f in fl]
    results = {}
    if with_modules:
        paths = {p["path"].lower() for p in procs.values() if p.get("path") and len(p["path"]) > 6}
        for m in c.modules():
            mid = m.get("id")
            if m.get("status") in (None, "idle"):
                continue
            try:
                r = c.module(mid)
            except SentinelError:
                continue
            results[mid] = r
            rows = (r.get("table") or {}).get("rows") or []
            for f in r.get("flags") or []:
                if not isinstance(f, dict):
                    continue
                keys = set()
                text = f"{f.get('text') or ''}".lower()
                if r.get("table") and isinstance(f.get("line"), int) and 0 <= f["line"] < len(rows):
                    keys |= row_keys(rows[f["line"]])
                keys.update(("path", pth) for pth in PATH_RE.findall(text))
                keys.update(("persistence_path", p) for p in paths if p in text)
                items.append(Item(f"module:{mid}", E.finding(f"module:{mid}", f"{f.get('line')}|{f.get('why')}|{f.get('text')}", f.get("sev") or "info",
                                                              "heuristic", f"{f.get('why')}: {f.get('text')}", [f"module:{mid}"]), keys))
    # a process whose path appears in an autostart finding shares that persistence key
    persisted = {k[1] for i in items for k in i.keys if k[0] == "persistence_path"}
    for i in items:
        if i.source in ("live.proc", "live.conn"):
            i.keys.update(("persistence_path", k[1]) for k in list(i.keys) if k[0] == "path" and k[1] in persisted)
    items = [i for i in items if rank_of(i.finding["severity"]) >= floor]
    uniq = {i.finding["id"]: i for i in items}
    return list(uniq.values()), live, results


@tool("list_findings")
def list_findings(c, severity: str | None = None, basis: str | None = None, source: str | None = None, limit: int = E.DEFAULT_LIMIT):
    limit = E.clamp_limit(limit)
    if severity and severity not in E.LEVEL_RANK:
        return E.error("validation_failed", "severity must be info, low, med or high")
    if basis and basis not in E.BASES:
        return E.error("validation_failed", "basis must be confirmed, heuristic or external_claim")
    items, _, _ = gather(c, rank_of(severity, 0) if severity else 0)
    if basis:
        items = [i for i in items if i.finding["basis"] == basis]
    if source:
        items = [i for i in items if i.source.startswith(source)]
    items.sort(key=lambda i: (-rank_of(i.finding["severity"]), i.source, i.finding["title"]))
    shown = [i.finding for i in items[:limit]]
    by_sev = {s: sum(1 for i in items if i.finding["severity"] == s) for s in ("high", "med", "low", "info")}
    by_src = {}
    for i in items:
        by_src[i.source.split(":")[0]] = by_src.get(i.source.split(":")[0], 0) + 1
    return E.ok(f"{len(items)} finding(s): {by_sev['high']} high, {by_sev['med']} med, {by_sev['low']} low, {by_sev['info']} info",
                {"total": len(items), "by_severity": by_sev, "by_source": by_src}, shown, truncated=len(items) > limit,
                next_steps=["get_process or get_scan_result for the source of a finding", "correlate_findings to cluster related ones"])


# ------------------------------------------------------------------ summarize / timeline / correlate

@tool("summarize_investigation")
def summarize_investigation(c, investigation_id: str):
    iid = ident(investigation_id, "investigation_id")
    inv = c.v1("GET", f"/investigations/{iid}")
    rows, total = all_evidence(c, iid)
    buckets = {"confirmed": [], "heuristic": [], "external_claim": []}
    by_kind, by_trust = {}, {}
    for ev in rows:
        by_kind[ev.get("kind")] = by_kind.get(ev.get("kind"), 0) + 1
        by_trust[ev.get("trust_class")] = by_trust.get(ev.get("trust_class"), 0) + 1
        buckets[evidence_basis(ev)].append({"id": ev.get("id"), "kind": ev.get("kind"), "source": ev.get("source"), "observed_at": ev.get("observed_at"),
                                            "limitations": (ev.get("limitations") or [])[:2]})
    rs = inv.get("rule_severity") or {}
    for sev, text in flag_pairs(rs.get("flags")):
        buckets["heuristic"].append({"id": None, "kind": "rule.flag", "source": "legacy deterministic rules", "severity": sev, "text": text})
    questions = []
    t = (inv.get("target") or {}).get("type")
    if t == "artifact" and not any(str(k).startswith("static.") for k in by_kind):
        questions.append("No static analysis exists for this artifact (analyze_file).")
    try:
        tl = c.v1("GET", f"/investigations/{iid}/timeline", query={"limit": 1})
        if ((tl.get("page") or {}).get("total") or 0) <= 1:
            questions.append("The timeline has no events beyond creation (build_incident_timeline can add live data).")
    except SentinelError:
        questions.append("The timeline could not be read.")
    if "history.baseline_diff" not in by_kind:
        questions.append("The current state has not been compared with a baseline (compare_snapshot).")
    if t == "artifact" and "intel.reputation" not in by_kind:
        questions.append("No intelligence lookup has been made for this artifact's hash (lookup_virustotal needs a person's approval).")
    cap = 30
    data = {"target": inv.get("target"), "rule_severity": rs, "status": inv.get("status"),
            "confirmed": buckets["confirmed"][:cap], "heuristic": buckets["heuristic"][:cap], "external": buckets["external_claim"][:cap],
            "evidence_counts": {"total": total, "by_kind": by_kind, "by_trust_class": by_trust}, "open_questions": questions}
    findings = []
    for sev, text in flag_pairs(rs.get("flags")):
        findings.append(E.finding("investigation", f"{investigation_id}|{text}", sev, "heuristic", text, [f"investigation:{investigation_id}"]))
    for basis in ("confirmed", "external_claim"):
        for ev in buckets[basis][:10]:
            findings.append(E.finding("evidence", ev["id"] or "", "info", basis, f"{ev['kind']} from {ev['source']}", [f"evidence:{ev['id']}"]))
    return E.ok(f"{(inv.get('target') or {}).get('label') or t}: rule severity {rs.get('severity')}, {len(buckets['confirmed'])} confirmed, "
                f"{len(buckets['heuristic'])} heuristic, {len(buckets['external_claim'])} external item(s), {len(questions)} open question(s)",
                data, findings, truncated=any(len(v) > cap for v in buckets.values()) or total > len(rows), next_steps=questions[:3])


@tool("build_incident_timeline")
def build_incident_timeline(c, investigation_id: str | None = None, pid: int | None = None, window_s: int = 3600):
    if not investigation_id and pid is None:
        return E.error("validation_failed", "Give investigation_id or pid")
    window = timedelta(seconds=max(60, min(int(window_s), 86400)))
    events, steps, iid = [], [], ident(investigation_id, "investigation_id") if investigation_id else None
    target_start = None
    live = c.live()
    procs = by_pid(live)
    if iid:
        tl = c.v1("GET", f"/investigations/{iid}/timeline", query={"limit": 200, "window_s": min(int(window_s), 86400)})
        ident_info = tl.get("identity") or {}
        pid = pid if pid is not None else ident_info.get("pid")
        target_start = parse_ts(ident_info.get("created_utc") or ident_info.get("created"))
        for it in tl.get("items") or []:
            events.append({"ts": utc_iso(it.get("at")), "source": f"investigation:{it.get('source')}", "kind": it.get("kind"),
                           "summary": it.get("summary") or "", "basis": "confirmed" if it.get("trust_class") == "machine_observation"
                           and not str(it.get("kind") or "").startswith(HEURISTIC_EVIDENCE) else "heuristic",
                           "refs": [r for r in (it.get("evidence_ref"), it.get("id")) if r]})
    focus, ancestor_ids = [], set()
    if pid is not None and pid in procs:
        p = procs[pid]
        chain = ancestry(procs, p)
        ancestor_ids = {a["pid"] for a in chain}
        focus = [p, *chain, *[x for x in procs.values() if x.get("ppid") == pid and x["pid"] != pid]]
        target_start = target_start or parse_ts(p.get("start"))
    elif pid is not None:
        steps.append(f"pid {pid} is not running now; only recorded investigation data and audit entries are included")
    anchor = target_start or now()
    lo, hi = anchor - window, anchor + window
    for p in focus:
        st = parse_ts(p.get("start"))
        if st and lo <= st <= hi:
            role = "target" if p["pid"] == pid else "ancestor" if p["pid"] in ancestor_ids else "child"
            events.append({"ts": utc_iso(st), "source": "live.process", "kind": "process.start",
                           "summary": f"{role} {p.get('name')} (pid {p['pid']}) started: {(p.get('cmd') or '')[:200]}", "basis": "confirmed",
                           "refs": [f"pid:{p['pid']}"]})
    obs = utc_iso(datetime.fromtimestamp(live["ts"], timezone.utc)) if live.get("ts") else utc_iso(now())
    fpids = {p["pid"] for p in focus}
    for cn in live.get("conns") or []:
        if cn.get("pid") in fpids and cn.get("st") != "Listen":
            events.append({"ts": obs, "source": "live.connection", "kind": "connection.observed",
                           "summary": f"{cn.get('name')} (pid {cn.get('pid')}) {cn.get('proto')} {cn.get('st')} to {cn.get('ra')}:{cn.get('rp')}"
                                      f" (observed at collection time; start unknown)", "basis": "confirmed", "refs": [f"pid:{cn.get('pid')}"]})
    needles = {(p.get("path") or "").lower() for p in focus if p.get("path")} | {(p.get("name") or "").lower() for p in focus if len(p.get("name") or "") >= 4}
    needles.discard("")
    if needles:
        for m in c.modules():
            if m.get("status") in (None, "idle"):
                continue
            fin = parse_ts(m.get("finished"))
            if not fin or not lo <= fin <= hi:
                continue
            try:
                r = c.module(m["id"])
            except SentinelError:
                continue
            for f in r.get("flags") or []:
                if isinstance(f, dict) and any(n in str(f.get("text") or "").lower() for n in needles):
                    events.append({"ts": utc_iso(fin), "source": f"module:{m['id']}", "kind": "scan.flag", "summary": f"{f.get('why')}: {f.get('text')}",
                                   "basis": "heuristic", "refs": [f"module:{m['id']}"]})
    if iid:
        for a in c.v1("GET", "/audit", query={"limit": 200}).get("items") or []:
            if a.get("target") == investigation_id:
                events.append({"ts": utc_iso(a.get("at")), "source": "audit", "kind": a.get("action"), "summary": f"{a.get('actor')}: {a.get('action')} ({a.get('outcome')})",
                               "basis": "confirmed", "refs": [f"audit:{a.get('id')}"]})
    events.sort(key=lambda e: (e["ts"] or "", e["source"]))
    cut = len(events) > 200
    steps.append("Timestamps are UTC. Connection events carry collection time because connection start is not recorded.")
    return E.ok(f"{min(len(events), 200)} event(s) within {int(window.total_seconds())}s of {utc_iso(anchor)}", {"anchor": utc_iso(anchor), "window_s": int(window.total_seconds()),
                "events": events[:200], "pid": pid}, truncated=cut, next_steps=steps)


@tool("correlate_findings")
def correlate_findings(c, investigation_id: str | None = None, pid: int | None = None, path: str | None = None, sha256: str | None = None,
                       remote: str | None = None):
    seed_keys = set()
    if investigation_id:
        _, s = subject_seed(c, ident(investigation_id, "investigation_id"))
        pid, path, sha256, remote = (pid if pid is not None else s["pid"], path or s["path"], sha256 or s["sha256"], remote or s["remote"])
    if pid is not None:
        seed_keys.add(("pid_or_ancestry", f"pid:{pid}"))
    if path:
        seed_keys.add(("path", path.lower()))
    if sha256:
        seed_keys.add(("sha256", sha256.lower()))
    if remote:
        seed_keys.add(("remote_host_or_ip", remote.lower()))
    items, _, _ = gather(c, 0)
    groups = {}
    for i in items:
        for k in i.keys:
            groups.setdefault(k, []).append(i)
    clusters = []
    for (ktype, key), members in groups.items():
        if len(members) < 2 or (seed_keys and (ktype, key) not in seed_keys and not any((ktype, key) in i.keys and i.keys & seed_keys for i in members)):
            continue
        ids = sorted({m.finding["id"] for m in members})
        if len(ids) < 2:
            continue
        clusters.append({"key_type": ktype, "key": key, "members": ids, "titles": [m.finding["title"] for m in members[:5]], "basis": "heuristic",
                         "severity": max((m.finding["severity"] for m in members), key=rank_of)})
    clusters.sort(key=lambda x: (-rank_of(x["severity"]), -len(x["members"])))
    shown = clusters[:E.DEFAULT_LIMIT]
    findings = [E.finding("correlation", f"{x['key_type']}|{x['key']}", x["severity"], "heuristic",
                          f"{len(x['members'])} findings share {x['key_type']} {x['key']}", [f"finding:{m}" for m in x["members"][:10]]) for x in shown]
    return E.ok(f"{len(clusters)} cluster(s) among {len(items)} finding(s)", {"clusters": shown, "findings_considered": len(items),
                "seed": {"pid": pid, "path": path, "sha256": sha256, "remote": remote}}, findings, truncated=len(clusters) > len(shown),
                next_steps=["Correlation is not causation; use get_process and build_incident_timeline to verify a cluster."])


# ------------------------------------------------------------------ behavior assessment

def check(name, result, basis, detail):
    return {"check": name, "result": result, "basis": basis, "detail": detail}


def autostart_refs(c, path, limit=5):
    """Where an autostart entry (persistence, tasks, autoruns) references ``path``: ``(refs, modules_available)``."""
    low, refs, avail = path.lower(), [], 0
    for mid in ("persistence", "tasks", "autoruns"):
        r = c.module(mid)
        if is_not_run(r):
            continue
        avail += 1
        for name, lines in sections(r.get("text")):
            refs += [{"module": mid, "section": name, "entry": ln} for ln in lines if low in ln.lower()]
        for row in (r.get("table") or {}).get("rows") or []:
            cells = [str(x) for x in row.get("cells") or []]
            if any(low in x.lower() for x in cells):
                refs.append({"module": mid, "section": "table", "entry": " | ".join(cells[:6])[:300]})
    return refs[:limit], avail


def behavior_checks(c, live, p):
    procs = by_pid(live)
    name = (p.get("name") or "").lower()
    path = p.get("path") or ""
    state = sig_state(p)
    flags = flag_pairs(p.get("flags"))
    conns = [cn for cn in live.get("conns") or [] if cn.get("pid") == p["pid"]]
    public = [cn for cn in conns if cn.get("public") and cn.get("st") == "Established"]
    parent = procs.get(p.get("ppid"))
    untrusted = state in ("unsigned", "invalid") or any("staging folder" in t for _, t in flags)
    out = []
    out.append(check("signature_state", "fail" if state == "invalid" else "warn" if state == "unsigned" else "pass" if state == "valid" else "unknown",
                     "confirmed", f"Authenticode status {sig_status_text(p)}" if state != "n/a" else "No executable path (system process or access denied)"))
    stage = any("staging folder" in t for _, t in flags) or bool(path and STAGING_PATH.search(path) and not state == "valid")
    out.append(check("path_in_user_writable_or_staging", "warn" if stage else "pass" if path else "unknown", "heuristic",
                     f"Runs from a user-writable or staging folder: {path}" if stage else (path or "no path")))
    kids = [x for x in procs.values() if x.get("ppid") == p["pid"] and (x.get("name") or "").lower() in SPAWN_SUSPECT]
    pname = (parent.get("name") or "").lower() if parent else ""
    anomaly_parent = pname in OFFICE | BROWSERS | PDF and name in SPAWN_SUSPECT
    anomaly_kids = name in OFFICE | BROWSERS | PDF and kids
    out.append(check("parent_child_anomaly", "fail" if anomaly_parent or anomaly_kids else "pass", "heuristic",
                     f"{pname} started {name}" if anomaly_parent else (f"{name} started {', '.join(sorted({(k.get('name') or '') for k in kids}))}" if anomaly_kids
                                                                         else "no document-app or browser to script-host/LOLBin relationship")))
    out.append(check("lolbin_with_public_connection", "warn" if name in LOLBINS and public else "pass", "heuristic",
                     f"{name} has {len(public)} established public connection(s)" if name in LOLBINS and public else "not a LOLBin with public connections"))
    out.append(check("public_connections_count", "warn" if len(public) > 10 else "pass", "confirmed", f"{len(public)} established connection(s) to public addresses"))
    if path:
        refs, avail = autostart_refs(c, path)
        res = "unknown" if not avail else ("warn" if refs and untrusted else "pass")
        out.append(check("persistence_entry_references_path", res, "confirmed",
                         f"{len(refs)} autostart reference(s): " + "; ".join(f"{r['module']}/{r['section']}: {r['entry'][:120]}" for r in refs[:3]) if refs
                         else ("no persistence, tasks or autoruns scan has run" if not avail else "no autostart entry references this path")))
    else:
        out.append(check("persistence_entry_references_path", "unknown", "confirmed", "no executable path"))
    cmd = p.get("cmd") or ""
    evil = any("download-and-run" in t.lower() or "obfuscated" in t.lower() for _, t in flags)
    odd = name in SCRIPT_HOSTS and bool(STAGING_PATH.search(cmd))
    out.append(check("script_host_command_line", "fail" if evil else "warn" if odd else "pass", "heuristic",
                     "Sentinel flagged an obfuscated or download-and-run command line" if evil else
                     (f"{name} runs content from a staging/user-writable location" if odd else "no script-host indicators in the command line")))
    service = bool(parent and (parent.get("name") or "").lower() == "services.exe")
    hidden = not p.get("title") and not service
    out.append(check("hidden_window", "warn" if hidden and untrusted else "pass", "heuristic",
                     "no visible window, not a service, and the file is unsigned or in a staging folder" if hidden and untrusted
                     else ("no visible window (normal for background software)" if hidden else "has a window or is a service")))
    highs = [t for s, t in flags if s == "high"]
    meds = [t for s, t in flags if s == "med"]
    out.append(check("legacy_flags", "fail" if highs else "warn" if meds else "pass", "heuristic",
                     "; ".join((highs + meds)[:5]) if highs or meds else "Sentinel's own rules raised no medium or high flag"))
    st = parse_ts(p.get("start"))
    recent = bool(st and now() - st < timedelta(hours=24))
    out.append(check("unsigned_and_recent", "warn" if recent and state in ("unsigned", "invalid") else "pass", "confirmed",
                     f"started {p.get('start')}, signature {state}"))
    return out


def sig_status_text(p):
    s = p.get("sig")
    return f"{s.get('status')} (signer: {s.get('signer') or 'none'})" if isinstance(s, dict) else "not checked yet"


def assess(checks):
    if any(x["result"] == "fail" and x["basis"] == "confirmed" for x in checks):
        return "likely_malicious"
    weight = sum(1 for x in checks if x["result"] == "warn") + sum(3 for x in checks if x["result"] == "fail")  # a heuristic fail counts as three warns
    return "suspicious" if weight >= 3 else "benign_looking"


@tool("analyze_process_behavior")
def analyze_process_behavior(c, pid: int):
    live = c.live()
    p = by_pid(live).get(pid)
    if p is None:
        return E.error("not_found", f"No live process with pid {pid}", "It may have exited; call list_processes.")
    checks = behavior_checks(c, live, p)
    verdict = assess(checks)
    findings = [E.finding("behavior", f"{pid}|{p.get('start')}|{x['check']}", "high" if x["result"] == "fail" else "low", x["basis"],
                          f"{x['check']}: {x['detail']}", [f"pid:{pid}"]) for x in checks if x["result"] in ("warn", "fail")]
    data = {"pid": pid, "name": p.get("name"), "path": p.get("path"), "checks": checks, "assessment": verdict, "basis": "heuristic",
            "not_a_verdict": NOT_A_VERDICT}
    counts = {r: sum(1 for x in checks if x["result"] == r) for r in ("pass", "warn", "fail", "unknown")}
    return E.ok(f"{p.get('name')} pid {pid}: {verdict} ({counts['fail']} fail, {counts['warn']} warn, {counts['unknown']} unknown). Heuristic, not a verdict.",
                data, findings, next_steps=["recommend_remediation for suggested actions (present them to the user first)",
                                            "analyze_file on the path for static analysis"] if verdict != "benign_looking" else [])


# ------------------------------------------------------------------ evidence package / remediation advice

@tool("collect_evidence_package")
def collect_evidence_package(c, investigation_id: str):
    iid = ident(investigation_id, "investigation_id")
    exp = c.v1("POST", f"/investigations/{iid}/export", {"format": "json", "include_raw": False}, timeout=60)
    rows, total = all_evidence(c, iid, cap=2000)
    live_rows = [e for e in rows if not e.get("superseded_by")]
    pairs = sorted([e["id"], e.get("digest")] for e in live_rows)
    digest = hashlib.sha256(json.dumps(pairs, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    by_kind, by_trust = {}, {}
    for e in rows:
        by_kind[e.get("kind")] = by_kind.get(e.get("kind"), 0) + 1
        by_trust[e.get("trust_class")] = by_trust.get(e.get("trust_class"), 0) + 1
    manifest = {"investigation_id": investigation_id,
                "evidence": [{"id": e.get("id"), "kind": e.get("kind"), "trust_class": e.get("trust_class"), "sha256_of_data": e.get("digest")} for e in rows[:E.MAX_LIMIT]],
                "digest": digest, "counts": {"total": total, "by_kind": by_kind, "by_trust_class": by_trust},
                "export": {"id": exp.get("id"), "filename": exp.get("filename"), "size": exp.get("size"), "sha256": exp.get("sha256"), "redacted": exp.get("redacted")},
                "resource_uri": f"sentinel://investigations/{investigation_id}/export"}
    return E.ok(f"Evidence package: {total} item(s), bundle digest {digest[:16]}...; full redacted JSON at the resource_uri", manifest,
                truncated=len(rows) > E.MAX_LIMIT, next_steps=["Read the resource_uri for the complete report; nothing was written to disk."])


def rec(action, rationale, tool_name, manual_steps, reversible, risk, tool_args=None):
    return {"action": action, "rationale": rationale, "basis": "heuristic", "tool": tool_name, "tool_args": tool_args, "manual_steps": manual_steps,
            "reversible": reversible, "risk": risk}


@tool("recommend_remediation")
def recommend_remediation(c, investigation_id: str | None = None, pid: int | None = None, path: str | None = None):
    if not (investigation_id or pid is not None or path):
        return E.error("validation_failed", "Give investigation_id, pid or path")
    reviewed = False
    if investigation_id:
        _, seed = subject_seed(c, ident(investigation_id, "investigation_id"))
        pid, path = (pid if pid is not None else seed["pid"]), (path or seed["path"])
        reviewed = any(r.get("decision") == "false_positive" for r in c.v1("GET", "/fp-reviews", query={"investigation_id": investigation_id, "limit": 20}).get("items") or [])
    if path:
        path = check_path(path)
    live = c.live()
    procs = by_pid(live)
    targets = [procs[pid]] if pid is not None and pid in procs else [p for p in procs.values() if path and (p.get("path") or "").lower() == path.lower()]
    path = path or (targets[0].get("path") if targets else None)
    recs = []
    for p in targets:
        flags = flag_pairs(p.get("flags"))
        state = sig_state(p)
        staging = any("staging folder" in t for _, t in flags)
        if state in ("unsigned", "invalid") and staging:
            recs.append(rec(f"Terminate {p.get('name')} (pid {p['pid']})", "The process is unsigned or has an invalid signature, runs from a user-writable staging folder and is running now.",
                            "terminate_process", ["Copy the SHA-256 first (get_file_info) so the file can be identified later.",
                                                  "After termination, delete or quarantine the file manually; Sentinel has no quarantine or delete tool."],
                            False, "medium: unsaved work in the process is lost", {"pid": p["pid"], "start": p.get("start"), "reason": "<explain why>"}))
        bad_conns = [cn for cn in live.get("conns") or [] if cn.get("pid") == p["pid"] and cn.get("public") and rank_of(E.level_name(cn.get("level")), -1) >= 1]
        if bad_conns:
            cn = bad_conns[0]
            recs.append(rec(f"Block {cn.get('ra')}:{cn.get('rp')} for {p.get('name')}", "A public connection from this process carries a Sentinel flag: " +
                            "; ".join(t for _, t in flag_pairs(cn.get("flags")))[:200], None,
                            [f"Add an outbound Windows Firewall rule blocking {cn.get('ra')} (or the program {p.get('path')}).", "Sentinel does not change firewall rules."],
                            True, "low: the rule can be removed"))
        signer = (p.get("sig") or {}).get("signer") or ""
        if flags and state == "valid" and "microsoft" in signer.lower():
            if reviewed:
                recs.append(rec(f"Exclude {p.get('name')} from Sentinel's flags", "A false-positive review exists and the binary is Microsoft-signed.", "add_exclusion",
                                ["Check the exclusion list afterwards (Sentinel -> Exclusions)."], True, "low: hides future detections for this process",
                                {"kind": "process", "value": p.get("name"), "note": "false positive reviewed"}))
            else:
                recs.append(rec("Review the flags on this Microsoft-signed binary as a possible false positive",
                                "Flagged but validly signed by Microsoft. Record the review before any exclusion.", "record_false_positive_review",
                                ["After a review exists, add_exclusion may be offered."], True, "low"))
    if path:
        refs, _ = autostart_refs(c, path)
        if refs:
            recs.append(rec("Remove the autostart entry that launches this file", "An autostart location references the file: " + refs[0]["entry"][:200], None,
                            [f"Entry found in {refs[0]['module']} ({refs[0]['section']}); remove it with Autoruns, Task Scheduler, services.msc or regedit as appropriate.",
                             "Remove the entry before deleting the file so it is not recreated."], True, "medium: wrong removal can break software"))
    if not recs:
        recs.append(rec("No action", "Nothing Sentinel flagged for this target warrants remediation.", None, [], True, "none"))
    return E.ok(f"{len(recs)} advisory recommendation(s); nothing was changed", {"recommendations": recs, "target": {"pid": pid, "path": path}},
                [E.finding("remediation", f"{pid}|{path}|{r['action']}", "info", "heuristic", r["action"]) for r in recs],
                next_steps=["Present these to the user and wait for their decision before calling terminate_process or add_exclusion.",
                            "Those tools still need profile=remediation and a person's approval in Sentinel."])
