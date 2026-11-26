"""Evidence-based post-session report. Observations only: no verdict, never "clean"."""
from collections import Counter

from .safety import NETWORK_POLICY, SIMULATED_INTERNET_REASON
from .telemetry import CATEGORIES, EVENT_STATUSES, is_persistence_write

REPORT_VERSION = 1
MAX_REFS = 50
INCOMPLETE_WARNING = ("Observation is incomplete. Sandbox telemetry covers only what the backend's collector can see; "
                      "missing categories, telemetry gaps and evasive samples mean absent behavior is not evidence of safety.")
QUIET_WARNING = ("Quiet is not clean: few or no observed actions can mean the sample detected the sandbox, waited longer than "
                 "the session, needed user interaction or network access, or acted in ways the collector cannot see.")
ESCALATION_TEXT = ("Escalate to a dedicated, isolated virtual machine (Hyper-V VM or Windows Sandbox with networking disabled "
                   "and no mapped host folders). Sandboxie-Plus shares the host kernel and is not VM-equivalent.")
SHARED_KERNEL_WARNING = ("This run used a shared-kernel sandbox (Sandboxie-Plus), not a virtual machine. A kernel or driver "
                         "exploit can escape it and malware can detect it; do not treat a quiet run as safe.")
EXECUTABLE_FORMATS = ("pe", "script")


def _refs(events):
    return [e["id"] for e in events[:MAX_REFS]]


def build(session, artifact, events, gaps, coverage, *, generated_at, isolation_model=None):
    """``session``: public session dict; ``artifact``: Artifact dict or None; ``events``: normalized events with ids;
    ``gaps``: stored gap dicts; ``coverage``: backend category visibility."""
    by_cat = {c: {s: 0 for s in EVENT_STATUSES} for c in CATEGORIES}
    for e in events:
        by_cat[e["category"]][e["status"]] += 1
    executed = session.get("started_at") is not None
    procs = [e for e in events if e["kind"] == "process.start"]
    net = [e for e in events if e["category"] == "network"]
    net_ok = [e for e in net if e["status"] == "successful"]
    persist = [e for e in events if is_persistence_write(e)]
    blocked = [e for e in events if e["status"] == "blocked"]
    modules = [e for e in events if e["category"] == "module"]
    file_writes = [e for e in events if e["category"] == "file" and e["kind"] != "file.delete"]

    highlights = []
    if procs:
        images = Counter((e["target"].get("image") or (e["process"] or {}).get("image") or "?") for e in procs)
        highlights.append({"kind": "process_activity", "summary": f"{len(procs)} process start(s) observed",
                           "values": [{"value": k, "count": v} for k, v in images.most_common(10)], "event_ids": _refs(procs)})
    if net:
        highlights.append({"kind": "network_attempts",
                           "summary": f"{len(net)} network attempt(s); {len(net) - len(net_ok)} not successful under policy '{NETWORK_POLICY}'",
                           "event_ids": _refs(net)})
    if net_ok:
        highlights.append({"kind": "network_policy_violation",
                           "summary": f"{len(net_ok)} network attempt(s) reported as successful although network policy is "
                                      "'off'; treat containment as failed", "event_ids": _refs(net_ok)})
    if persist:
        highlights.append({"kind": "persistence_locations", "summary": f"{len(persist)} write(s) to autostart or system locations",
                           "event_ids": _refs(persist)})
    if file_writes:
        highlights.append({"kind": "file_activity", "summary": f"{len(file_writes)} file create/write/rename operation(s)",
                           "event_ids": _refs(file_writes)})
    if modules:
        highlights.append({"kind": "module_loads", "summary": f"{len(modules)} module load(s)", "event_ids": _refs(modules)})
    if blocked:
        highlights.append({"kind": "enforcement", "summary": f"{len(blocked)} operation(s) blocked by sandbox policy",
                           "event_ids": _refs(blocked)})

    gap_list = list(gaps)
    for cat in CATEGORIES:
        vis = coverage.get(cat, "none")
        if vis != "observed":
            gap_list.append({"id": None, "category": cat, "reason": "no_visibility" if vis == "none" else "partial_visibility",
                             "detail": f"backend collector visibility for {cat} events is '{vis}'", "lost_count": None,
                             "from": None, "to": None})

    factors = []
    fmt = (artifact or {}).get("format")
    if fmt in EXECUTABLE_FORMATS:
        factors.append({"text": f"artifact format '{fmt}' is executable content", "event_ids": []})
    if net:
        factors.append({"text": "the sample attempted network access", "event_ids": _refs(net)})
    if persist:
        factors.append({"text": "the sample wrote to autostart or system locations", "event_ids": _refs(persist)})
    if len(procs) > 1:
        factors.append({"text": "the sample started additional processes", "event_ids": _refs(procs)})
    if blocked:
        factors.append({"text": "sandbox policy had to block operations", "event_ids": _refs(blocked)})
    if net_ok:
        factors.append({"text": "network activity succeeded despite network policy 'off'", "event_ids": _refs(net_ok)})
    high = bool(factors)
    warnings = [INCOMPLETE_WARNING]
    if not executed:
        warnings.insert(0, "The sample was not executed in this session; there are no behavioral observations.")
    if executed and len(events) < 5:
        warnings.append(QUIET_WARNING)
    if gaps:
        warnings.append(f"{len(gaps)} telemetry gap(s) were recorded during the session (see gaps).")
    if isolation_model == "shared_kernel":
        warnings.append(SHARED_KERNEL_WARNING)
    reasons = [f["text"] for f in factors]
    if not executed:
        reasons.append("the sample was not executed, so nothing was observed")
    if executed and len(events) < 5:
        reasons.append("little or no behavior was observed; evasive samples stay quiet in detectable sandboxes")
    if gaps or any(coverage.get(c, "none") != "observed" for c in CATEGORIES):
        reasons.append("telemetry was incomplete (gaps or categories without full visibility)")
    return {
        "schema_version": REPORT_VERSION,
        "session_id": session["id"], "backend_id": session["backend_id"], "artifact_id": session["artifact_id"],
        "artifact_sha256": session["artifact_sha256"], "config_digest": session["config_digest"],
        "state": session["state"], "executed": executed, "network_policy": NETWORK_POLICY,
        "window": {"started_at": session.get("started_at"), "ended_at": session.get("ended_at"),
                   "duration_s": session["duration_s"]},
        "generated_at": generated_at,
        "observation": {"complete": False, "warning": INCOMPLETE_WARNING},
        "interpretation": "Behavioral observations only; this report contains no verdict. " + QUIET_WARNING,
        "warnings": warnings,
        "summary": {"events_total": len(events), "by_category": by_cat},
        "highlights": highlights,
        "coverage": {c: coverage.get(c, "none") for c in CATEGORIES},
        "gaps": gap_list,
        "risk": {"level": "high" if high else "unknown", "factors": factors},
        "escalation": {"recommended": bool(reasons), "recommendation": ESCALATION_TEXT,
                       "reasons": reasons or ["no escalation trigger observed; observation is still incomplete"]},
        "simulated_internet": {"available": False, "reason": SIMULATED_INTERNET_REASON},
        "limitations": [
            INCOMPLETE_WARNING,
            "All paths, image names, registry keys and hosts in events originate from the sample's environment and are untrusted.",
            "File identity (SHA-256) is not runtime identity; process identities inside the sandbox are the collector's view.",
            "The report never states that a file is clean or safe.",
        ] + ([SHARED_KERNEL_WARNING] if isolation_model == "shared_kernel" else []),
    }
