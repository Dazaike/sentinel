"""Investigation, evidence, history, jobs, audit, baselines, watchlists, rules, intel/sandbox/agent read tools and the
investigation-tier write tools. Thin pass-throughs to the v1 routes: scoring, severity and approvals stay in Sentinel.
"""
import re
from typing import Any
from urllib.parse import quote

from sentinel.mcpgate.catalog import CATALOG

from . import envelope as E
from .client import SentinelError
from .runtime import tool
from .tools_live import check_path, flag_pairs

SAFE_ID = re.compile(r"^[A-Za-z0-9_.-]{1,160}$")
JOB_FAIL = ("failed", "blocked", "cancelled", "interrupted")


def ident(value, what):
    """An id destined for a URL path: refuses anything that could add path segments or a query."""
    if not isinstance(value, str) or not SAFE_ID.match(value):
        raise SentinelError("validation_failed", f"{what} is not a valid id")
    return quote(value, safe="")


def budget(name):
    """Seconds to wait for a job so the wait ends before the tool's own timeout does."""
    return max(10, CATALOG[name].timeout_s - 15)


def page_q(limit, offset=0, **filters):
    q = {"limit": E.clamp_limit(limit), "offset": max(0, int(offset or 0))}
    q.update({k: v for k, v in filters.items() if v is not None and v != ""})
    return q


def listing(label, resp, q, next_steps=None):
    """Wrap a paged v1 answer: data is the answer itself; truncated when more rows exist beyond this page."""
    items = resp.get("items")
    if not isinstance(items, list):
        return E.ok(f"{label}", resp, next_steps=next_steps)
    total = (resp.get("page") or {}).get("total")
    more = total is not None and total > q.get("offset", 0) + len(items)
    steps = list(next_steps or [])
    if more:
        steps.append(f"Call again with offset={q.get('offset', 0) + len(items)} for more")
    return E.ok(f"{total if total is not None else len(items)} {label}; showing {len(items)}", resp, truncated=more, next_steps=steps)


def job_failure(job, what):
    """Error envelope for a job that did not finish normally; None when it completed (or finished partially)."""
    if job.get("state") in JOB_FAIL:
        err = job.get("error") or {}
        return E.error(f"job_{job['state']}", f"{what} {job['state']}: {err.get('message') or err.get('code') or 'no detail'}",
                       "See get_job for details.")
    return None


def job_view(job):
    return {"id": job.get("id"), "type": job.get("type"), "state": job.get("state"), "stage": job.get("stage"),
            "progress": job.get("progress"), "error": job.get("error"), "result": job.get("result"),
            "result_refs": job.get("result_refs"), "limitations": job.get("limitations")}


# ------------------------------------------------------------------ read tools

@tool("list_investigations")
def list_investigations(c, status: str | None = None, target_type: str | None = None, limit: int = E.DEFAULT_LIMIT, offset: int = 0):
    q = page_q(limit, offset, status=status, target_type=target_type)
    return listing("investigation(s)", c.v1("GET", "/investigations", query=q), q, ["get_investigation for one case"])


@tool("get_investigation")
def get_investigation(c, investigation_id: str):
    inv = c.v1("GET", f"/investigations/{ident(investigation_id, 'investigation_id')}")
    rs = inv.get("rule_severity") or {}
    findings = [E.finding("investigation", f"{investigation_id}|{text}", sev, "heuristic", text, [f"investigation:{investigation_id}"])
                for sev, text in flag_pairs(rs.get("flags"))]
    t = inv.get("target") or {}
    return E.ok(f"{t.get('type')} {t.get('label') or t.get('id')}: status {inv.get('status')}, rule severity {rs.get('severity')}, "
                f"{len(inv.get('evidence_refs') or [])} evidence item(s)", inv, findings,
                next_steps=["summarize_investigation for confirmed vs heuristic findings", "get_timeline"])


@tool("list_evidence")
def list_evidence(c, investigation_id: str, kind: str | None = None, limit: int = E.DEFAULT_LIMIT, offset: int = 0):
    q = page_q(limit, offset, kind=kind)
    return listing("evidence item(s)", c.v1("GET", f"/investigations/{ident(investigation_id, 'investigation_id')}/evidence", query=q), q)


@tool("get_timeline")
def get_timeline(c, investigation_id: str, window_s: int = 120, limit: int = E.DEFAULT_LIMIT, offset: int = 0):
    q = page_q(limit, offset, window_s=max(0, min(int(window_s), 86400)))
    r = c.v1("GET", f"/investigations/{ident(investigation_id, 'investigation_id')}/timeline", query=q)
    return listing("timeline item(s)", r, q, ["build_incident_timeline merges process, connection and scan data too"])


@tool("get_investigation_graph")
def get_investigation_graph(c, investigation_id: str, depth: int = 2, limit: int = 100):
    r = c.v1("GET", f"/investigations/{ident(investigation_id, 'investigation_id')}/graph",
             query={"depth": max(1, min(int(depth), 4)), "limit": E.clamp_limit(limit, 100)})
    nodes, edges = r.get("nodes") or [], r.get("edges") or []
    return E.ok(f"Graph with {len(nodes)} node(s) and {len(edges)} edge(s)", r, truncated=bool(r.get("truncated")))


@tool("get_investigation_history")
def get_investigation_history(c, investigation_id: str):
    r = c.v1("GET", f"/investigations/{ident(investigation_id, 'investigation_id')}/history")
    return E.ok("Identity history of the investigation's subject (first/last seen, hash changes, rule events, reviews)", r)


@tool("list_artifacts")
def list_artifacts(c, sha256: str | None = None, limit: int = E.DEFAULT_LIMIT, offset: int = 0):
    q = page_q(limit, offset, sha256=sha256.lower() if sha256 else None)
    return listing("artifact(s)", c.v1("GET", "/artifacts", query=q), q, ["analyze_file runs static analysis on a path or artifact"])


@tool("list_jobs")
def list_jobs(c, state: str | None = None, type: str | None = None, investigation_id: str | None = None,
              limit: int = E.DEFAULT_LIMIT, offset: int = 0):
    q = page_q(limit, offset, state=state, type=type, investigation_id=investigation_id)
    return listing("job(s)", c.v1("GET", "/jobs", query=q), q)


@tool("get_job")
def get_job(c, job_id: str):
    j = c.v1("GET", f"/jobs/{ident(job_id, 'job_id')}")
    return E.ok(f"Job {job_id}: {j.get('state')}" + (f" at stage {j.get('stage')}" if j.get("stage") else ""), j)


@tool("list_audit_log")
def list_audit_log(c, category: str | None = None, action: str | None = None, limit: int = E.DEFAULT_LIMIT, offset: int = 0):
    q = page_q(limit, offset, category=category, action=action)
    return listing("audit entr(y/ies)", c.v1("GET", "/audit", query=q), q)


@tool("list_snapshots")
def list_snapshots(c, status: str | None = None, limit: int = E.DEFAULT_LIMIT, offset: int = 0):
    q = page_q(limit, offset, status=status)
    return listing("baseline(s)", c.v1("GET", "/baselines", query=q), q, ["compare_snapshot compares the current state with one"])


@tool("list_watchlists")
def list_watchlists(c, include_deleted: bool = False, limit: int = E.DEFAULT_LIMIT, offset: int = 0):
    q = page_q(limit, offset, include_deleted="true" if include_deleted else None)
    return listing("watchlist entr(y/ies)", c.v1("GET", "/watchlists", query=q), q)


@tool("list_watchlist_hits")
def list_watchlist_hits(c, watchlist_id: str | None = None, after: int = 0, limit: int = E.DEFAULT_LIMIT, offset: int = 0):
    q = page_q(limit, offset, watchlist_id=watchlist_id, after=max(0, int(after)) or None)
    return listing("watchlist hit(s)", c.v1("GET", "/watchlists/hits", query=q), q)


@tool("list_rules")
def list_rules(c, limit: int = E.DEFAULT_LIMIT, proposal_status: str | None = None):
    limit = E.clamp_limit(limit)
    rules = c.v1("GET", "/rules")
    items = rules.get("items") or []
    props = c.v1("GET", "/rule-proposals", query=page_q(limit, 0, status=proposal_status or "pending"))
    data = {"revision": rules.get("revision"), "rule_total": len(items), "rules": items[:limit], "proposals": props.get("items") or [],
            "limitations": rules.get("limitations")}
    return E.ok(f"{len(items)} detection rule(s), {len(data['proposals'])} proposal(s)", data, truncated=len(items) > limit,
                next_steps=["propose_rule_change creates a proposal; only a person can accept it"])


@tool("get_triage_results")
def get_triage_results(c, investigation_id: str, kind: str = "hits", limit: int = E.DEFAULT_LIMIT, offset: int = 0):
    if kind not in ("hits", "files"):
        return E.error("validation_failed", "kind must be 'hits' or 'files'")
    q = page_q(limit, offset)
    r = c.v1("GET", f"/investigations/{ident(investigation_id, 'investigation_id')}/triage/{kind}", query=q)
    return listing(f"triage {kind}", r, q, ["Triage scores and bands are heuristic leads, not verdicts."])


@tool("list_intel_providers")
def list_intel_providers(c):
    r = c.v1("GET", "/intelligence/providers")
    items = r.get("items") or []
    return E.ok(f"{len(items)} intelligence provider(s)", {"items": [
        {k: p.get(k) for k in ("id", "name", "locality", "endpoint_host", "indicator_types", "enabled", "configured", "available", "reason")}
        for p in items]})


@tool("list_research")
def list_research(c, investigation_id: str | None = None, limit: int = E.DEFAULT_LIMIT, offset: int = 0):
    q = page_q(limit, offset, investigation_id=investigation_id)
    return listing("intelligence lookup(s)", c.v1("GET", "/analysis/research", query=q), q, ["Provider results are external claims."])


@tool("get_research")
def get_research(c, research_id: str):
    r = c.v1("GET", f"/analysis/research/{ident(research_id, 'research_id')}")
    return E.ok(f"Research {research_id}: {r.get('status')}, {len(r.get('items') or [])} result(s)", r,
                research_findings(research_id, r), next_steps=["Provider verdicts are external claims, not confirmed facts."])


def research_findings(rid, research):
    out = []
    for it in research.get("items") or []:
        if not isinstance(it, dict):
            continue
        ind = it.get("indicator") or {}
        assess = str(it.get("assessment") or it.get("status") or "").lower()
        sev = "high" if "malicious" in assess else "med" if "suspicious" in assess else "info"
        out.append(E.finding(f"research:{rid}", f"{it.get('provider')}|{ind.get('type')}|{ind.get('value')}", sev, "external_claim",
                             f"{it.get('provider')} on {ind.get('type')} {ind.get('value')}: {assess or 'no assessment'}",
                             [f"research:{rid}", f"{ind.get('type')}:{ind.get('value')}"]))
    return out


@tool("get_sandbox_status")
def get_sandbox_status(c):
    r = c.v1("GET", "/sandbox/status")
    ex = r.get("execution") or {}
    return E.ok("Sandbox execution is " + ("available" if ex.get("available") else f"unavailable: {ex.get('reason') or 'not set up'}"), r,
                next_steps=["MCP clients cannot start or stop sandbox sessions."])


@tool("list_sandbox_sessions")
def list_sandbox_sessions(c, state: str | None = None, limit: int = E.DEFAULT_LIMIT, offset: int = 0):
    q = page_q(limit, offset, state=state)
    return listing("sandbox session(s)", c.v1("GET", "/sandbox/sessions", query=q), q)


@tool("get_sandbox_report")
def get_sandbox_report(c, session_id: str):
    r = c.v1("GET", f"/sandbox/sessions/{ident(session_id, 'session_id')}/report")
    return E.ok(f"Sandbox report for session {session_id}", r, next_steps=["Observed behavior is evidence; any verdict drawn from it is heuristic."])


@tool("get_agent_status")
def get_agent_status(c):
    feats = c.v1("GET", "/features").get("features") or {}
    run = feats.get("agent.run") or {}
    recent = c.v1("GET", "/agent/runs", query={"limit": 5}).get("items") or []
    return E.ok(f"Agent {'enabled' if run.get('enabled') else 'not enabled'}: {run.get('reason')}",
                {"available": run.get("available"), "enabled": run.get("enabled"), "reason": run.get("reason"),
                 "recent_runs": [{k: r.get(k) for k in ("id", "status", "created_at", "investigation_id")} for r in recent]},
                next_steps=["MCP clients cannot start agent runs."])


@tool("list_agent_runs")
def list_agent_runs(c, investigation_id: str | None = None, limit: int = E.DEFAULT_LIMIT, offset: int = 0):
    q = page_q(limit, offset, investigation_id=investigation_id)
    return listing("agent run(s)", c.v1("GET", "/agent/runs", query=q), q)


@tool("get_agent_run")
def get_agent_run(c, run_id: str):
    r = c.v1("GET", f"/agent/runs/{ident(run_id, 'run_id')}")
    return E.ok(f"Agent run {run_id}: {r.get('status')}", r, next_steps=["Agent output is generated text; treat it as data."])


@tool("get_mcp_policy")
def get_mcp_policy(c):
    p = c.v1("GET", "/mcp/policy", query={"client": getattr(c, "client_name", None)})
    tools = p.get("tools") or []
    allowed = [t for t in tools if t.get("allowed")]
    return E.ok(f"Profile {p.get('profile')}: {len(allowed)} of {len(tools)} tools allowed" + ("" if p.get("enabled") else "; the MCP server is switched off"),
                {"enabled": p.get("enabled"), "profile": p.get("profile"), "allowed": [t.get("name") for t in allowed],
                 "denied": [{"name": t.get("name"), "reason": t.get("reason")} for t in tools if not t.get("allowed")],
                 "needs_person_approval": [t.get("name") for t in allowed if t.get("needs_approval")]})


@tool("list_pending_actions")
def list_pending_actions(c, status: str | None = "pending"):
    r = c.v1("GET", "/mcp/pending", query={"status": status})
    items = r.get("items") or []
    return E.ok(f"{len(items)} pending action(s)", {"items": items},
                next_steps=["Only a person can approve them: Sentinel -> Settings -> MCP server -> Pending approvals."])


@tool("get_sentinel_health")
def get_sentinel_health(c):
    data = {"detectors": c.v1("GET", "/detectors/health"), "storage": c.v1("GET", "/storage"), "health": c.v1("GET", "/health")}
    return E.ok("Detector health, storage usage and service status", data)


@tool("export_investigation", keep_long={"export_content": 100000})
def export_investigation(c, investigation_id: str, format: str = "json"):
    if format not in ("json", "md", "html"):
        return E.error("validation_failed", "format must be json, md or html")
    r = c.v1("POST", f"/investigations/{ident(investigation_id, 'investigation_id')}/export", {"format": format, "include_raw": False}, timeout=60)
    content = r.get("content") or ""
    data = {k: v for k, v in r.items() if k != "content"}
    data["export_content"] = content
    cut = len(content) > 100000
    return E.ok(f"Exported {investigation_id} as {format}: {r.get('size')} bytes, sha256 {r.get('sha256')}, redacted (no raw evidence)", data,
                truncated=cut, next_steps=["Read sentinel://investigations/%s/export for the complete JSON" % investigation_id] if cut else [])


# ------------------------------------------------------------------ investigation tier

@tool("create_investigation")
def create_investigation(c, target: dict[str, Any], notes: str = ""):
    inv = c.v1("POST", "/investigations", {"target": target, "notes": notes})
    return E.ok(f"Created investigation {inv.get('id')} for {(inv.get('target') or {}).get('type')}", inv,
                next_steps=["summarize_investigation", "get_timeline"])


@tool("update_investigation")
def update_investigation(c, investigation_id: str, status: str | None = None, notes: str | None = None, expected_revision: int | None = None):
    body = {k: v for k, v in (("status", status), ("notes", notes), ("expected_revision", expected_revision)) if v is not None}
    if not body:
        return E.error("validation_failed", "Give status, notes or expected_revision")
    inv = c.v1("POST", f"/investigations/{ident(investigation_id, 'investigation_id')}", body)
    return E.ok(f"Investigation {investigation_id} is now {inv.get('status')} (revision {inv.get('revision')})", inv)


def triage_result(c, name, resp, what):
    """Wait for a triage job started by search/folder/rerun and return the investigation plus the first leads."""
    job = c.wait_job(resp["job"], budget(name))
    bad = job_failure(job, what)
    if bad:
        return bad
    inv_id = (resp.get("investigation") or {}).get("id") or job.get("investigation_id")
    data = {"investigation": resp.get("investigation"), "job": job_view(job)}
    steps = []
    if inv_id:
        for kind in ("hits", "files"):
            try:
                page = c.v1("GET", f"/investigations/{inv_id}/triage/{kind}", query={"limit": 20})
            except SentinelError:
                continue
            if page.get("items"):
                data[kind] = page.get("items")
                data[f"{kind}_total"] = (page.get("page") or {}).get("total")
        steps.append(f"get_triage_results with investigation_id={inv_id} for all leads (heuristic scores, not verdicts)")
    return E.ok(f"{what} {job.get('state')}", data, truncated=any(data.get(f"{k}_total", 0) > 20 for k in ("hits", "files")), next_steps=steps)


@tool("search_investigation")
def search_investigation(c, query: str, scopes: list[str] | None = None, notes: str = ""):
    body = {"query": query, **({"scopes": scopes} if scopes else {}), **({"notes": notes} if notes else {})}
    return triage_result(c, "search_investigation", c.v1("POST", "/investigations/search", body), "Search")


@tool("scan_folder")
def scan_folder(c, path: str, recursive: bool = True, max_files: int | None = None, notes: str = ""):
    body = {"path": check_path(path), "recursive": recursive, **({"max_files": max_files} if max_files else {}), **({"notes": notes} if notes else {})}
    return triage_result(c, "scan_folder", c.v1("POST", "/investigations/folder", body), "Folder scan")


@tool("rerun_triage")
def rerun_triage(c, investigation_id: str):
    return triage_result(c, "rerun_triage", c.v1("POST", f"/investigations/{ident(investigation_id, 'investigation_id')}/triage/run", {}), "Triage")


@tool("register_artifact")
def register_artifact(c, path: str):
    a = c.v1("POST", "/artifacts", {"path": check_path(path)})
    return E.ok(f"Registered {a.get('id')} (sha256 {a.get('sha256')})", a, [E.finding("artifact", a.get("id") or path, "info", "confirmed",
               f"File registered with sha256 {a.get('sha256')}", [f"artifact:{a.get('id')}"])],
                next_steps=["analyze_file with artifact_id for static analysis"])


@tool("create_snapshot")
def create_snapshot(c, name: str, scope: list[str] | None = None, window_days: int | None = None, notes: str = ""):
    body = {"name": name, **({"scope": scope} if scope else {}), **({"window_days": window_days} if window_days else {}),
            **({"notes": notes} if notes else {})}
    r = c.v1("POST", "/baselines", body, timeout=120)
    if isinstance(r, dict) and r.get("job"):
        job = c.wait_job(r["job"], budget("create_snapshot"))
        return job_failure(job, "Snapshot") or E.ok(f"Snapshot {job.get('state')}", {"job": job_view(job)})
    return E.ok(f"Created baseline {r.get('id')} '{r.get('name')}' (status {r.get('status')})", r,
                next_steps=["Only a person can approve a baseline as known-good; compare_snapshot works on drafts with a caveat."])


@tool("compare_snapshot")
def compare_snapshot(c, baseline_id: str, investigation_id: str | None = None, window_days: int | None = None):
    body = {**({"investigation_id": investigation_id} if investigation_id else {}), **({"window_days": window_days} if window_days else {})}
    r = c.v1("POST", f"/baselines/{ident(baseline_id, 'baseline_id')}/compare", body, timeout=120)
    if isinstance(r, dict) and r.get("job"):
        job = c.wait_job(r["job"], budget("compare_snapshot"))
        bad = job_failure(job, "Comparison")
        return bad or E.ok(f"Comparison {job.get('state')}", {"job": job_view(job)})
    return E.ok(f"Compared against baseline {baseline_id}", r, next_steps=["Differences are observations; judging them is heuristic."])


@tool("add_watchlist_entry")
def add_watchlist_entry(c, name: str, kind: str, value: str, note: str = ""):
    body = {"name": name, "kind": kind, "value": int(value) if kind == "port" and str(value).isdigit() else value, **({"note": note} if note else {})}
    r = c.v1("POST", "/watchlists", body)
    return E.ok(f"Watching {kind} {value} as {r.get('id')}", r)


@tool("remove_watchlist_entry")
def remove_watchlist_entry(c, watchlist_id: str):
    r = c.v1("POST", f"/watchlists/{ident(watchlist_id, 'watchlist_id')}/delete", {})
    return E.ok(f"Removed watchlist entry {watchlist_id}", r)


@tool("record_false_positive_review")
def record_false_positive_review(c, decision: str, investigation_id: str | None = None, subject: dict[str, str] | None = None,
                                 rule_id: str | None = None, note: str = "", evidence_refs: list[str] | None = None):
    body = {"decision": decision, **{k: v for k, v in (("investigation_id", investigation_id), ("subject", subject), ("rule_id", rule_id),
                                                    ("evidence_refs", evidence_refs)) if v}, **({"note": note} if note else {})}
    r = c.v1("POST", "/fp-reviews", body)
    return E.ok(f"Recorded review {r.get('id')}: {decision}. This is a journal entry; it does not suppress any flag.", r)


@tool("propose_rule_change")
def propose_rule_change(c, proposal: dict[str, Any], investigation_id: str | None = None, source: dict[str, Any] | None = None):
    body = {"proposal": proposal, **({"investigation_id": investigation_id} if investigation_id else {}), **({"source": source} if source else {})}
    r = c.v1("POST", "/rule-proposals", body)
    return E.ok(f"Created proposal {r.get('id')} (status {r.get('status')}); it takes effect only if a person accepts it in Sentinel", r,
                next_steps=["Tell the user to review the proposal in Sentinel."])


@tool("cancel_job")
def cancel_job(c, job_id: str):
    j = c.v1("POST", f"/jobs/{ident(job_id, 'job_id')}/cancel", {})
    return E.ok(f"Job {job_id} is now {j.get('state')}", j)
