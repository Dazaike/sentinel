"""Unified investigation timeline and identity history (ledger §8b).

Sources: the investigation's evidence (observations, intel, static, AI, rule decisions, sandbox, history), recorded
observations (``hist_event``), the rule-event journal (``sentinel.rules.list_events``), the false-positive journal,
replays and watchlist hits. Rules:

- every timestamp is normalized to UTC and carries ``at_quality``: ``observed`` (time the source says the thing
  happened, e.g. process creation, rule event), ``collected`` (time a collector captured it), ``estimated`` (derived,
  e.g. a process end between two snapshots or a snapshot without a collection time), ``missing``;
- runtime identity is PID + creation time. A PID seen with another creation time is a different process; it is
  shown only as a warning (``correlation.basis = "pid_reuse_different_process"``), never merged;
- ``relation`` is ``same_identity`` (same PID + creation time, or owned by it), ``temporal`` (only near in time) or
  ``null`` (attached evidence or attribute correlation); every correlation is labelled as correlation, not causation;
- dedup is conservative: only items of the same kind and source with the same content digest, the same timestamp
  and the same identity are merged (``duplicates`` lists the merged references);
- gaps: holes in recorded live coverage inside the timeline window, or no recording at all.
"""
from sentinel.foundation.errors import NotFound
from sentinel.foundation.util import iso, loads

from .common import CORRELATION_NOTE, clip, conn_key, epoch_of, norm_ts, path_norm, proc_key
from .recorder import GAP_S

MAX_EVIDENCE = 2000
MAX_EVENTS = 5000
TEMPORAL_WINDOW_S = 120
TEMPORAL_KINDS = ("process.first_seen", "connection.first_seen", "item.added", "item.changed", "file.hash_changed",
                  "scan.completed", "scan.failed")


def subject_of(ctx, inv_id):
    """What the investigation is about, as history identities. Raises 404 for an unknown investigation."""
    inv = ctx.investigations.get(inv_id, with_snapshot=True)
    snap = inv.get("snapshot") or {}
    data = snap.get("data") or {}
    rec = data.get("record") or {}
    t = inv["target"]["type"]
    s = {"type": t, "investigation": inv, "key": None, "quality": None, "pid": None, "created": None, "created_utc": None,
         "name": None, "path": None, "path_norm": None, "sha256": set(), "conn_key": None, "item_key": None, "ips": set(),
         "hosts": set(), "ports": set(), "label": inv["target"].get("label")}
    if t == "process":
        s.update(pid=rec.get("pid"), created=rec.get("start"), name=rec.get("name"), path=rec.get("path"))
    elif t == "connection":
        owner = rec.get("owner_process") or {}
        s.update(pid=rec.get("pid"), created=owner.get("start"))
        s["ips"].update(x for x in [rec.get("ra")] if x)
        s["hosts"].update(x for x in [rec.get("host")] if x)
        s["ports"].update(x for x in [rec.get("rp")] if x is not None)
    elif t == "finding":
        mod = (rec.get("module") or {}).get("id") or ((data.get("target") or {}).get("request") or {}).get("module")
        s["item_key"] = f"{mod}|{rec.get('key')}" if mod else None
        s["module"] = mod
    elif t == "artifact":
        s.update(path=rec.get("path"))
        if rec.get("sha256"):
            s["sha256"].add(rec["sha256"])
    if isinstance(s["pid"], int):
        s["key"], s["quality"] = proc_key(s["pid"], s["created"], s["name"], s["path"])
        s["created_utc"] = norm_ts(s["created"])[0] if s["created"] else None
        row = ctx.db.query_one("SELECT name, path, sha256, last_seen FROM hist_process WHERE key = ?", (s["key"],))
        if row:
            s["name"] = s["name"] or row["name"]
            s["path"] = s["path"] or row["path"]
            s["last_seen"] = row["last_seen"]
            if row["sha256"]:
                s["sha256"].add(row["sha256"])
    if t == "connection" and s["key"]:
        s["conn_key"] = conn_key(s["key"], rec.get("pid"), rec.get("proto"), rec.get("la"), rec.get("lp"), rec.get("ra"), rec.get("rp"))
    s["path_norm"] = path_norm(s["path"])
    if s["path_norm"]:
        for r in ctx.db.query("SELECT sha256 FROM hist_file_version WHERE path_norm = ?", (s["path_norm"],)):
            s["sha256"].add(r["sha256"])
    for ev in _evidence(ctx, inv_id, limit=500)[0]:
        d = ev.get("data") or {}
        for k in ("sha256",):
            v = d.get(k) if isinstance(d, dict) else None
            if isinstance(v, str) and len(v) == 64:
                s["sha256"].add(v.lower())
    return s


def _evidence(ctx, inv_id, limit=MAX_EVIDENCE):
    items, total = ctx.evidence.list(investigation_id=inv_id, limit=limit, offset=0)
    return items, total


def _ev_summary(ev):
    k, d = ev["kind"], ev.get("data") if isinstance(ev.get("data"), dict) else {}
    rec = d.get("record") if isinstance(d.get("record"), dict) else {}
    rule = d.get("rule") if isinstance(d.get("rule"), dict) else {}
    if k == "observation.process":
        return f"Snapshot: {rec.get('name') or '?'} (PID {rec.get('pid')}), rule severity {rule.get('severity', 'unknown')}"
    if k == "observation.connection":
        return (f"Snapshot: connection {rec.get('la')}:{rec.get('lp')} -> {rec.get('ra') or '*'}:{rec.get('rp')} "
                f"({rec.get('st')}), rule severity {rule.get('severity', 'unknown')}")
    if k == "observation.finding":
        return f"Snapshot: {(rec.get('module') or {}).get('id')} finding {clip(rec.get('key'), 160)}"
    if k == "observation.artifact":
        return f"Artifact registered: {rec.get('display_name')} sha256 {str(rec.get('sha256'))[:16]}…"
    if k.startswith("intel."):
        ind = d.get("indicator") or {}
        return f"Intelligence (external claim): {ind.get('type')} {clip(ind.get('value'), 120)}, {len(d.get('results') or [])} provider result(s)"
    if k == "ai.interpretation":
        return (f"AI interpretation (model opinion, not proof): verdict {d.get('verdict')}, confidence {d.get('confidence')}, "
                f"model {d.get('model')}")
    if k == "rules.decision":
        return f"Rule decision: {d.get('event') or d.get('type') or d.get('status') or 'recorded'} {d.get('rule_id') or ''}".strip()
    if k.startswith("static."):
        return f"Static analysis result ({k})"
    if k.startswith("deep."):
        return f"Deep analysis result ({k})"
    if k.startswith("sandbox."):
        return "Sandbox report (coverage gaps apply; quiet is not clean)"
    if k.startswith("history."):
        return f"History result ({k})"
    return f"Evidence {k}"


def _ev_process(ev):
    d = ev.get("data") if isinstance(ev.get("data"), dict) else {}
    ident = d.get("process_identity")
    if isinstance(ident, str) and ident.startswith("proc:"):
        _, pid, created = ident.split(":", 2)
        return {"pid": int(pid), "created": created}, ident
    return None, None


def _quality(ev):
    if not ev.get("observed_at"):
        return "missing"
    d = ev.get("data") if isinstance(ev.get("data"), dict) else {}
    if ev["kind"].startswith("observation."):
        return "collected" if d.get("collected_at") else "estimated"
    return "collected"


def _item(**kw):
    base = {"id": None, "at": None, "at_quality": "missing", "kind": None, "source": None, "summary": "", "evidence_ref": None,
            "history_ref": None, "process": None, "relation": None, "correlation": None, "trust_class": None, "duplicates": []}
    base.update(kw)
    return base


def build_timeline(ctx, inv_id, *, window_s=TEMPORAL_WINDOW_S):
    s = subject_of(ctx, inv_id)
    items, limitations = [], []
    same = s["key"] if s["quality"] == "pid_created" else None
    evs, ev_total = _evidence(ctx, inv_id)
    if ev_total > len(evs):
        limitations.append(f"Only the first {len(evs)} of {ev_total} evidence rows are on the timeline.")
    for ev in evs:
        proc, ident = _ev_process(ev)
        rel = "same_identity" if same and ident == same else None
        at, note = norm_ts(ev.get("observed_at")) if ev.get("observed_at") else (None, "missing")
        items.append(_item(id=f"tl_ev_{ev['id']}", at=at, at_quality=_quality(ev), kind=ev["kind"], source=ev["source"],
                           summary=_ev_summary(ev), evidence_ref=ev["id"], process=proc, relation=rel, trust_class=ev["trust_class"],
                           correlation={"basis": "same_identity" if rel else "attached_evidence"},
                           superseded_by=ev.get("superseded_by"), _dedup=(ev["kind"], ev["source"], ev["digest"], at, ident)))
    if s["created_utc"]:
        items.append(_item(id=f"tl_created_{s['key']}", at=s["created_utc"], at_quality="observed", kind="process.created",
                           source="sentinel.live (process creation time reported by Windows)",
                           summary=f"{s['name'] or '?'} (PID {s['pid']}) created", process={"pid": s["pid"], "created": s["created"]},
                           relation="same_identity" if same else None, correlation={"basis": "same_identity" if same else "pid_only"},
                           trust_class="machine_observation", _dedup=None))
    elif s["type"] in ("process", "connection"):
        limitations.append("The process creation time is unknown: PID-only identity, so recorded history cannot be tied to it "
                           "with certainty and is not marked same_identity.")
    seen_seq = set()

    def add_events(rows, relation, basis, note=None):
        for r in rows:
            if r["seq"] in seen_seq:
                continue
            seen_seq.add(r["seq"])
            proc = {"pid": r["pid"], "created": r["proc_created"]} if r["pid"] is not None else None
            corr = {"basis": basis}
            if note:
                corr["note"] = note
            if relation == "temporal" and s.get("anchor_e") and r["at"]:
                corr["delta_s"] = round(epoch_of(r["at"]) - s["anchor_e"], 3)
            items.append(_item(id=f"tl_h_{r['id']}", at=r["at"], at_quality=r["at_quality"], kind=r["kind"], source=r["source"],
                               summary=r["summary"], history_ref=r["id"], process=proc, relation=relation, correlation=corr,
                               trust_class="machine_observation",
                               _dedup=(r["kind"], r["source"], r["digest"], r["at"], r["subject_key"])))

    q = "SELECT * FROM hist_event WHERE {} ORDER BY seq LIMIT ?"
    if same:
        add_events(ctx.db.query(q.format("pid = ? AND proc_created = ?"), (s["pid"], s["created"], MAX_EVENTS)), "same_identity",
                   "owner_process" if s["type"] == "connection" else "same_identity")
    elif s["key"]:
        add_events(ctx.db.query(q.format("subject_key = ?"), (s["key"], MAX_EVENTS)), None, "pid_only_identity",
                   "Identity without creation time; may include a different process that reused the PID.")
    if s["conn_key"]:
        add_events(ctx.db.query(q.format("subject_key = ?"), (s["conn_key"], 500)), "same_identity", "same_connection")
    if s["item_key"]:
        add_events(ctx.db.query(q.format("subject_key = ?"), (s["item_key"], 500)), "same_identity", "same_scan_item")
        if s.get("module"):
            add_events(ctx.db.query(q.format("subject_key = ? AND kind LIKE 'scan.%'"), (f"module:{s['module']}", 200)), None,
                       "same_module_scans")
    if isinstance(s["pid"], int):
        add_events(ctx.db.query(q.format("pid = ? AND kind = 'process.first_seen' AND (proc_created IS NULL OR proc_created <> ?)"),
                                (s["pid"], s["created"] or "", 50)), None, "pid_reuse_different_process",
                   "Same PID, different creation time: a different process. Shown as a warning, never merged.")
    if s["path_norm"]:
        add_events(ctx.db.query(q.format("path_norm = ? AND kind IN ('process.first_seen', 'file.hash_changed', 'item.added',"
                                         " 'item.changed', 'item.removed', 'process.hash_changed')"), (s["path_norm"], 500)), None,
                   "same_file_path", "Same file path; file identity is not runtime identity.")
    if s["sha256"]:
        marks = ",".join("?" * len(s["sha256"]))
        add_events(ctx.db.query(q.format(f"sha256 IN ({marks}) AND kind IN ('process.first_seen', 'file.hash_changed', 'item.added')"),
                                (*sorted(s["sha256"]), 500)), None, "same_sha256", "Same file hash.")
    anchor = s["created_utc"] or next((i["at"] for i in items if i["relation"] == "same_identity" and i["at"]), None) \
        or (s["investigation"].get("snapshot") or {}).get("observed_at")
    if anchor:
        s["anchor_e"] = epoch_of(anchor)
        lo, hi = iso_shift(anchor, -window_s), iso_shift(anchor, window_s)
        marks = ",".join("?" * len(TEMPORAL_KINDS))
        add_events(ctx.db.query(f"SELECT * FROM hist_event WHERE at >= ? AND at <= ? AND kind IN ({marks}) ORDER BY at LIMIT 200",
                                (lo, hi, *TEMPORAL_KINDS)), "temporal", "time_window",
                   f"Recorded within {window_s} s of the subject; {CORRELATION_NOTE}")
    for r in _rule_events(ctx, inv_id, s):
        items.append(_item(id=f"tl_r_{r['id']}", at=r["at"], at_quality="observed", kind=f"rules.{r['type']}", source="sentinel.rules",
                           summary=f"Rule journal: {r['type']} {r.get('rule_id') or ''} {('exception ' + r['exception_id']) if r.get('exception_id') else ''}".strip(),
                           history_ref=r["id"], relation=None, correlation={"basis": r["_basis"]}, trust_class="user_assertion"
                           if r["type"] in ("accepted", "rejected", "rolled_back") else "machine_observation",
                           _dedup=("rules", r["id"])))
    for r in ctx.db.query("SELECT * FROM hist_fp_review WHERE investigation_id = ? ORDER BY seq LIMIT 500", (inv_id,)):
        items.append(_item(id=f"tl_fp_{r['id']}", at=r["created_at"], at_quality="observed", kind="review.false_positive_journal",
                           source="user", summary=f"Review: {r['decision']}" + (f" ({r['rule_id']})" if r["rule_id"] else ""),
                           history_ref=r["id"], trust_class="user_assertion", correlation={"basis": "attached_review"}, _dedup=None))
    for r in ctx.db.query("SELECT id, mode, status, created_at FROM hist_replay WHERE investigation_id = ? ORDER BY created_at LIMIT 200",
                          (inv_id,)):
        items.append(_item(id=f"tl_rp_{r['id']}", at=r["created_at"], at_quality="observed", kind=f"replay.{r['mode']}",
                           source="sentinel.history", summary=f"Replay ({r['mode']}): {r['status']}", history_ref=r["id"],
                           correlation={"basis": "attached_replay"}, _dedup=None))
    keys = [k for k in (s["key"], s["conn_key"], s["item_key"]) if k]
    if keys:
        marks = ",".join("?" * len(keys))
        for r in ctx.db.query(f"SELECT h.*, w.name AS wname FROM hist_watch_hit h JOIN hist_watchlist w ON w.id = h.watchlist_id"
                              f" WHERE h.subject_key IN ({marks}) ORDER BY h.seq LIMIT 200", keys):
            items.append(_item(id=f"tl_w_{r['id']}", at=r["at"], at_quality="collected", kind="watchlist.hit", source="sentinel.history",
                               summary=f"Watchlist '{clip(r['wname'], 80)}' matched: {r['summary']}", history_ref=r["id"],
                               relation="same_identity", correlation={"basis": "watchlist_match"}, _dedup=None))
    merged = _dedup(items)
    timed = sorted((i for i in merged if i["at"]), key=lambda i: (i["at"], i["kind"], i["id"]))
    untimed = [i for i in merged if not i["at"]]
    out = timed + untimed
    if untimed:
        limitations.append(f"{len(untimed)} item(s) have no timestamp (at_quality 'missing'); they are listed after timed items, "
                           "not in time order.")
    gaps, glims = _gaps(ctx, timed, s.get("last_seen"))
    limitations += glims
    limitations.append(CORRELATION_NOTE)
    limitations.append("Summaries quote collected data (paths, command lines, finding text) that may be attacker-controlled; "
                       "render as text only.")
    if len(seen_seq) >= MAX_EVENTS:
        limitations.append(f"Recorded observations were capped at {MAX_EVENTS}.")
    return s, out, gaps, limitations


def iso_shift(iso_s, seconds):
    from datetime import datetime, timezone
    return iso(datetime.fromtimestamp(epoch_of(iso_s) + seconds, timezone.utc))


def _dedup(items):
    out, index = [], {}
    for it in items:
        key = it.pop("_dedup", None)
        if key is not None and key in index:
            index[key]["duplicates"].append(it["evidence_ref"] or it["history_ref"] or it["id"])
            continue
        if key is not None:
            index[key] = it
        out.append(it)
    return out


def _gaps(ctx, timed, last_seen=None):
    """Holes in live coverage between the first timed item and the later of the last item / the identity's last_seen."""
    lims = []
    if not timed:
        return [], lims
    lo, hi = timed[0]["at"], max(timed[-1]["at"], last_seen or "")
    if epoch_of(hi) - epoch_of(lo) > 30 * 86400:
        lo = iso_shift(hi, -30 * 86400)
        lims.append("Gap analysis covers the last 30 days of the timeline window only.")
    rows = ctx.db.query("SELECT start, end FROM hist_coverage WHERE source = 'live' AND end >= ? AND start <= ? ORDER BY start LIMIT 5000",
                        (lo, hi))
    if not ctx.db.scalar("SELECT 1 FROM hist_coverage WHERE source = 'live' LIMIT 1"):
        return [{"from": lo, "to": hi, "reason": "no live observations were recorded (history hook not wired or recording disabled); "
                                                 "only investigation evidence is shown"}], lims
    gaps, cursor = [], lo
    for r in rows:
        if epoch_of(r["start"]) - epoch_of(cursor) > GAP_S:
            gaps.append({"from": cursor, "to": r["start"], "reason": "no live snapshot recorded (Sentinel stopped, collector stalled "
                                                                     "or snapshots dropped)"})
        if r["end"] > cursor:
            cursor = r["end"]
    if epoch_of(hi) - epoch_of(cursor) > GAP_S:
        gaps.append({"from": cursor, "to": hi, "reason": "no live snapshot recorded after this time within the window"})
    return gaps, lims


def _rule_events(ctx, inv_id, s):
    svc = ctx.services.get("rules")
    if svc is None:
        return []
    try:
        props = {p["id"] for p in svc.list_proposals(investigation_id=inv_id, limit=200, offset=0)[0]}
    except Exception:  # noqa: BLE001
        props = set()
    out, after = [], 0
    try:
        import sentinel.rules as rules  # noqa: PLC0415 - optional neighbour
        for _ in range(25):
            items, nxt = rules.list_events(ctx, after=after, limit=200)
            for e in items:
                if e.get("proposal_id") in props:
                    out.append({**e, "_basis": "linked_proposal"})
                elif e.get("sha256") and e["sha256"] in s["sha256"]:
                    out.append({**e, "_basis": "same_sha256"})
            if not items or nxt == after:
                break
            after = nxt
    except Exception:  # noqa: BLE001 - rules journal unavailable
        return out
    return out


def identity_history(ctx, inv_id):
    s = subject_of(ctx, inv_id)
    out = {"schema_version": 1, "investigation_id": inv_id,
           "identity": {"type": s["type"], "key": s["key"] or s["conn_key"] or s["item_key"], "quality": s["quality"],
                        "pid": s["pid"], "created": s["created"], "created_utc": s["created_utc"], "name": s["name"],
                        "path": s["path"], "sha256": sorted(s["sha256"])},
           "first_seen": None, "last_seen": None, "recorded": False, "file": None, "versions": [], "hash_changes": [],
           "pid_reuse": [], "rule_events": [], "fp_reviews": [], "replays": [], "watch_hits": [], "limitations": []}
    row = None
    if s["conn_key"]:
        row = ctx.db.query_one("SELECT first_seen, last_seen, seen_count FROM hist_conn WHERE key = ?", (s["conn_key"],))
    elif s["item_key"]:
        mod, key = s["item_key"].split("|", 1)
        row = ctx.db.query_one("SELECT first_seen, last_seen FROM hist_item WHERE module = ? AND key = ?", (mod, key))
        out["versions"] = [_hev(r) for r in ctx.db.query("SELECT * FROM hist_event WHERE subject_key = ? AND kind LIKE 'item.%'"
                                                         " ORDER BY seq LIMIT 200", (s["item_key"],))]
    elif s["key"]:
        row = ctx.db.query_one("SELECT first_seen, last_seen, seen_count, ended_at FROM hist_process WHERE key = ?", (s["key"],))
    if row:
        out.update(first_seen=row["first_seen"], last_seen=row["last_seen"], recorded=True)
        if row.get("ended_at"):
            out["ended_at"] = row["ended_at"]
    else:
        out["limitations"].append("This identity was never recorded by the history recorder; first/last seen are unknown.")
    if s["path_norm"]:
        f = ctx.db.query_one("SELECT MIN(first_seen) AS first_seen, MAX(last_seen) AS last_seen, COUNT(*) AS identities"
                             " FROM hist_process WHERE path_norm = ?", (s["path_norm"],))
        out["file"] = {"path": s["path"], **f}
        out["versions"] += [{"path": r["path"], "sha256": r["sha256"], "source": r["source"], "signer": r["signer"],
                             "first_seen": r["first_seen"], "last_seen": r["last_seen"]}
                            for r in ctx.db.query("SELECT * FROM hist_file_version WHERE path_norm = ? ORDER BY first_seen LIMIT 200",
                                                  (s["path_norm"],))]
        out["hash_changes"] = [_hev(r) for r in ctx.db.query(
            "SELECT * FROM hist_event WHERE path_norm = ? AND kind IN ('file.hash_changed', 'process.hash_changed') ORDER BY seq LIMIT 200",
            (s["path_norm"],))]
    if isinstance(s["pid"], int):
        out["pid_reuse"] = [{"key": r["key"], "name": r["name"], "created_utc": r["created_utc"], "first_seen": r["first_seen"],
                             "last_seen": r["last_seen"], "note": "Different process that used the same PID."}
                            for r in ctx.db.query("SELECT * FROM hist_process WHERE pid = ? AND key <> ? ORDER BY first_seen LIMIT 50",
                                                  (s["pid"], s["key"] or ""))]
    out["rule_events"] = [{k: v for k, v in r.items() if not k.startswith("_")} | {"basis": r["_basis"]} for r in _rule_events(ctx, inv_id, s)]
    out["fp_reviews"] = [fp_out(r) for r in ctx.db.query("SELECT * FROM hist_fp_review WHERE investigation_id = ? ORDER BY seq LIMIT 200",
                                                         (inv_id,))]
    out["replays"] = [r for r in ctx.services["history"].replays.list(inv_id)]
    keys = [k for k in (s["key"], s["conn_key"], s["item_key"]) if k]
    if keys:
        marks = ",".join("?" * len(keys))
        out["watch_hits"] = [hit_out(r) for r in ctx.db.query(f"SELECT * FROM hist_watch_hit WHERE subject_key IN ({marks}) ORDER BY seq"
                                                              " LIMIT 200", keys)]
    if s["quality"] == "pid_only":
        out["limitations"].append("Identity has no creation time (PID only); PID reuse cannot be ruled out.")
    out["limitations"].append("Hashes are recorded only when a scan or artifact registration measured them; the recorder never "
                              "hashes files itself.")
    return out


def _hev(r):
    return {"id": r["id"], "at": r["at"], "at_quality": r["at_quality"], "kind": r["kind"], "summary": r["summary"],
            "data": loads(r["data"], {})}


def fp_out(r):
    return {"schema_version": 1, "id": r["id"], "seq": r["seq"], "investigation_id": r["investigation_id"],
            "subject": loads(r["subject"], {}), "rule_id": r["rule_id"], "decision": r["decision"], "note": r["note"],
            "evidence_refs": loads(r["evidence_refs"], []), "supersedes": r["supersedes"], "actor": r["actor"],
            "created_at": r["created_at"]}


def hit_out(r):
    return {"schema_version": 1, "id": r["id"], "seq": r["seq"], "watchlist_id": r["watchlist_id"], "at": r["at"],
            "subject_type": r["subject_type"], "subject_key": r["subject_key"], "summary": r["summary"],
            "data": loads(r["data"], {}), "retroactive": bool(r["retroactive"])}
