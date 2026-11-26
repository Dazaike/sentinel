"""User-created, versioned known-good baselines and comparisons.

A baseline is a *reference list* built from recorded observations and recorded scan results: executable
identities, services, scheduled tasks, autoruns, signatures and expected network context. Creating one trusts
nothing: it starts as ``draft`` and becomes ``approved`` only through a consumed ``history.baseline_approve``
approval bound to the baseline id and its content digest. An approved baseline never changes rules, exclusions,
severity or grading; it is only compared against. Approved content is immutable (SQLite triggers); a new version
supersedes the previous approved one of the same name.
"""
from datetime import datetime, timezone

from sentinel.foundation.errors import Conflict, NotFound, ValidationFailed
from sentinel.foundation.policy import Binding
from sentinel.foundation.util import SCHEMA_VERSION, digest, dumps, iso, loads, new_id

from .common import clip

SCOPES = ("executables", "services", "scheduled_tasks", "autoruns", "signatures", "network")
MAX_ITEMS = 20000
MAX_LIST = 500
SCOPE_MODULES = {"services": ("autoruns", "persistence"), "scheduled_tasks": ("autoruns", "tasks", "persistence"),
                 "autoruns": ("autoruns", "persistence"), "signatures": ("sigcheck",)}
SCOPE_CATEGORIES = {"services": ("service",), "scheduled_tasks": ("scheduled_task",), "autoruns": ("autorun", "driver", "persistence"),
                    "signatures": ("signature",)}
VOLATILE_FIELDS = {"VT detection"}
APPROVE_PARAMS_SCHEMA = {"type": "object", "additionalProperties": False, "properties": {}}
LIMITATIONS = [
    "A baseline is a comparison reference only: it never trusts, allowlists, excludes or re-grades anything.",
    "Built from what Sentinel recorded: processes seen by the live monitor while recording ran, and the latest results of "
    "scan modules that were run. Anything not observed in the window is not in the baseline.",
    "File hashes are present only where a scan or artifact registration measured them; the recorder never hashes files.",
]


def _since(ctx, days):
    return iso(datetime.fromtimestamp(ctx.clock.now().timestamp() - days * 86400, timezone.utc))


def collect(ctx, scope, window_days):
    """Current items for the given scopes from recorded observations -> ``(items: dict key->item, limitations, sources)``."""
    since = _since(ctx, window_days)
    items, lims, sources = {}, [], {}

    def put(key, sc, label, attrs):
        if len(items) >= MAX_ITEMS:
            return False
        items[key] = {"key": key, "scope": sc, "label": clip(label, 300), "attrs": attrs}
        return True

    if "executables" in scope:
        rows = ctx.db.query("SELECT path_norm, path, name, sha256, signer, sig_status, last_seen FROM hist_process"
                            " WHERE last_seen >= ? ORDER BY last_seen LIMIT 100000", (since,))
        agg = {}
        for r in rows:
            k = "exe:" + (r["path_norm"] or ("name:" + (r["name"] or "?").lower()))
            a = agg.setdefault(k, {"path": r["path"], "names": set(), "sha256": None, "signer": None, "sig_status": None,
                                   "path_known": bool(r["path_norm"])})
            a["names"].add((r["name"] or "").lower())
            a["sha256"] = r["sha256"] or a["sha256"]
            a["signer"], a["sig_status"] = r["signer"], r["sig_status"]
        for k, a in agg.items():
            if not put(k, "executables", a["path"] or k, {"path": a["path"], "names": sorted(a["names"]), "sha256": a["sha256"],
                                                          "signer": a["signer"], "sig_status": a["sig_status"]}):
                break
        sources["live"] = ctx.db.scalar("SELECT MAX(end) FROM hist_coverage WHERE source = 'live'")
        if not sources["live"]:
            lims.append("No live observations were recorded; executables scope is empty.")
    for sc in ("services", "scheduled_tasks", "autoruns", "signatures"):
        if sc not in scope:
            continue
        cats = SCOPE_CATEGORIES[sc]
        marks = ",".join("?" * len(cats))
        rows = ctx.db.query(f"SELECT module, key, category, data, sha256, signer FROM hist_item WHERE category IN ({marks})"
                            " AND last_seen >= ? AND (last_scan_id IS NULL OR last_scan_id NOT LIKE 'removed:%') LIMIT 100000",
                            (*cats, since))
        for r in rows:
            d = {k: v for k, v in loads(r["data"], {}).items() if k not in VOLATILE_FIELDS}
            if not put(f"{sc}:{r['module']}|{r['key']}", sc, f"{r['module']}: {r['key']}",
                       {"module": r["module"], "category": r["category"], "sha256": r["sha256"], "signer": r["signer"], "data": d}):
                break
        for mid in SCOPE_MODULES[sc]:
            sources[f"module:{mid}"] = ctx.db.scalar("SELECT MAX(finished) FROM hist_scan WHERE module = ? AND status = 'done'", (mid,))
        if not any(sources.get(f"module:{m}") for m in SCOPE_MODULES[sc]):
            lims.append(f"No recorded scan covers '{sc}' (modules: {', '.join(SCOPE_MODULES[sc])}); run them first.")
    if "network" in scope:
        rows = ctx.db.query("SELECT c.proto, c.lp, c.ra, c.rp, c.host, c.state, c.public, p.path_norm, p.path, p.name FROM hist_conn c"
                            " LEFT JOIN hist_process p ON p.key = c.proc_key WHERE c.last_seen >= ? LIMIT 100000", (since,))
        for r in rows:
            exe = r["path_norm"] or ("name:" + (r["name"] or "?").lower())
            if r["state"] == "Listen":
                k = f"network:listen|{exe}|{r['proto']}|{r['lp']}"
                attrs = {"exe": r["path"] or exe, "direction": "listen", "proto": r["proto"], "port": r["lp"]}
            elif r["ra"] and r["public"]:
                remote = (r["host"] or r["ra"]).lower()
                k = f"network:remote|{exe}|{r['proto']}|{remote}|{r['rp']}"
                attrs = {"exe": r["path"] or exe, "direction": "outbound", "proto": r["proto"], "remote": remote, "port": r["rp"]}
            else:
                continue
            if k not in items and not put(k, "network", f"{attrs['exe']} {attrs['direction']} {attrs.get('remote', '')}:{attrs['port']}",
                                          attrs):
                break
        lims.append("Network context uses public remote endpoints (reverse-DNS name when known) and listening ports; "
                    "private/loopback peers are not included.")
    if len(items) >= MAX_ITEMS:
        lims.append(f"Item cap of {MAX_ITEMS} reached; the list is incomplete.")
    return items, lims, sources


class Baselines:
    def __init__(self, ctx, recorder):
        self.ctx, self.recorder = ctx, recorder

    def create(self, body, *, request_id=None):
        scope = sorted(set(body.get("scope") or SCOPES))
        window = int(body.get("window_days") or 7)
        name = body["name"].strip()
        if not name:
            raise ValidationFailed("invalid baseline", [{"path": "$.name", "code": "required", "message": "name is required"}])
        self.recorder.sync_modules()
        items, lims, sources = collect(self.ctx, scope, window)
        content = sorted(items.values(), key=lambda i: i["key"])
        counts = {sc: sum(1 for i in content if i["scope"] == sc) for sc in scope}
        dig = digest(content)
        bid, now = new_id("hbl"), iso(self.ctx.clock.now())
        with self.ctx.db.transaction() as conn:
            ver = (conn.execute("SELECT MAX(version) FROM hist_baseline WHERE name = ?", (name,)).fetchone()[0] or 0) + 1
            conn.execute("INSERT INTO hist_baseline(id, schema_version, name, version, status, scope, window_days, items, item_count,"
                         " counts, digest, notes, limitations, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                         (bid, SCHEMA_VERSION, name, ver, "draft", dumps(scope), window, dumps(content), len(content), dumps(counts),
                          dig, body.get("notes") or "", dumps(LIMITATIONS + lims + [f"sources: {dumps(sources)}"]), now))
        self.ctx.audit.record("system", "history.baseline.create", actor="user", target=bid, request_id=request_id,
                              details={"name": name, "version": ver, "items": len(content), "digest": dig})
        return self.get(bid)

    def _row(self, bid):
        r = self.ctx.db.query_one("SELECT * FROM hist_baseline WHERE id = ?", (bid,))
        if not r:
            raise NotFound("baseline")
        return r

    def get(self, bid):
        return self._out(self._row(bid))

    def list(self, *, status=None, limit=50, offset=0):
        where, params = ("WHERE status = ?", [status]) if status else ("", [])
        total = self.ctx.db.scalar(f"SELECT COUNT(*) FROM hist_baseline {where}", params)
        rows = self.ctx.db.query(f"SELECT * FROM hist_baseline {where} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                                 [*params, limit, offset])
        return [self._out(r) for r in rows], total

    def items(self, bid, *, limit, offset):
        r = self._row(bid)
        content = loads(r["items"], [])
        return content[offset:offset + limit], len(content)

    @staticmethod
    def _out(r):
        return {"schema_version": r["schema_version"], "id": r["id"], "name": r["name"], "version": r["version"], "status": r["status"],
                "scope": loads(r["scope"], []), "window_days": r["window_days"], "item_count": r["item_count"],
                "counts": loads(r["counts"], {}), "digest": r["digest"], "notes": r["notes"], "created_at": r["created_at"],
                "approved_at": r["approved_at"], "approval_id": r["approval_id"], "superseded_by": r["superseded_by"],
                "trusted": False, "effect": "comparison reference only; never changes rules, exclusions or severity",
                "approval_action": "history.baseline_approve" if r["status"] == "draft" else None,
                "limitations": loads(r["limitations"], [])}

    # ---- approval

    def bind_approve(self, ctx, target, params):
        bid = (target or {}).get("baseline_id")
        if not isinstance(bid, str):
            raise ValidationFailed("invalid approval target", [{"path": "$.target.baseline_id", "code": "required",
                                                               "message": "baseline_id is required"}])
        r = self._row(bid)
        if r["status"] != "draft":
            raise Conflict("only draft baselines can be approved", {"reason": "not_draft", "status": r["status"]})
        if digest(loads(r["items"], [])) != r["digest"]:
            raise Conflict("baseline content does not match its digest", {"reason": "content_mismatch"})
        return Binding(target_digest=digest({"baseline_id": bid, "content_digest": r["digest"]}), scope=f"history.baseline:{bid}",
                       preview={"baseline_id": bid, "name": r["name"], "version": r["version"], "item_count": r["item_count"],
                                "counts": loads(r["counts"], {}), "content_digest": r["digest"],
                                "effect": "Marks this list as your reviewed known-good reference for comparisons. "
                                          "It does not trust, allowlist or re-grade anything."})

    def approve(self, bid, approval_id, *, request_id=None):
        if not approval_id:
            from sentinel.foundation.errors import ApiError  # noqa: PLC0415
            raise ApiError("approval_required", "approving a baseline requires a history.baseline_approve approval",
                           details={"approval_request": {"action": "history.baseline_approve", "target": {"baseline_id": bid},
                                                         "params": {}, "confirm": True}})
        self._row(bid)
        self.ctx.approvals.consume(approval_id, action="history.baseline_approve", target={"baseline_id": bid}, params={},
                                   request_id=request_id)
        now = iso(self.ctx.clock.now())
        with self.ctx.db.transaction() as conn:
            r = conn.execute("SELECT name, status FROM hist_baseline WHERE id = ?", (bid,)).fetchone()
            if r[1] != "draft":
                raise Conflict("baseline is no longer a draft", {"reason": "not_draft"})
            for (old,) in conn.execute("SELECT id FROM hist_baseline WHERE name = ? AND status = 'approved'", (r[0],)).fetchall():
                conn.execute("UPDATE hist_baseline SET status = 'superseded', superseded_by = ? WHERE id = ?", (bid, old))
            conn.execute("UPDATE hist_baseline SET status = 'approved', approved_at = ?, approval_id = ? WHERE id = ?",
                         (now, approval_id, bid))
        self.ctx.audit.record("system", "history.baseline.approve", actor="user", target=bid, request_id=request_id,
                              details={"approval_id": approval_id})
        return self.get(bid)

    # ---- compare

    def compare(self, bid, body, *, request_id=None):
        r = self._row(bid)
        base = {i["key"]: i for i in loads(r["items"], [])}
        scope = loads(r["scope"], [])
        window = int(body.get("window_days") or r["window_days"])
        self.recorder.sync_modules()
        cur, lims, sources = collect(self.ctx, scope, window)
        lims = list(lims)
        if r["status"] != "approved":
            lims.append(f"Baseline status is '{r['status']}': it has not been approved as a known-good reference.")
        rechecked = {}
        for sc in scope:
            if sc in SCOPE_MODULES:
                rechecked[sc] = any((sources.get(f"module:{m}") or "") >= r["created_at"] for m in SCOPE_MODULES[sc])
            elif sc in ("executables", "network"):
                rechecked[sc] = bool(sources.get("live")) and sources["live"] >= r["created_at"]
        added = [i for k, i in cur.items() if k not in base]
        removed, not_rechecked = [], []
        for k, i in base.items():
            if k in cur:
                continue
            (removed if rechecked.get(i["scope"]) else not_rechecked).append(i)
        changed = []
        for k, i in base.items():
            if k in cur and digest(i["attrs"]) != digest(cur[k]["attrs"]):
                changed.append({"key": k, "scope": i["scope"], "label": i["label"], "changes": _diff(i["attrs"], cur[k]["attrs"])})
        if not_rechecked:
            lims.append(f"{len(not_rechecked)} baseline item(s) were not re-observed because their source has not run since the "
                        "baseline was created; they are listed in not_rechecked, not as removed.")
        lims.append("'removed' means not observed in the comparison window; a process that simply was not running looks removed.")
        stale = self.stale_exclusions(window)
        result = {"schema_version": SCHEMA_VERSION, "id": new_id("hcmp"), "baseline_id": bid, "baseline_name": r["name"],
                  "baseline_version": r["version"], "baseline_status": r["status"], "window_days": window,
                  "generated_at": iso(self.ctx.clock.now()), "counts": {"added": len(added), "removed": len(removed),
                                                                         "changed": len(changed), "not_rechecked": len(not_rechecked),
                                                                         "stale_exclusions": sum(1 for s in stale if s["status"] == "stale")},
                  "added": added[:MAX_LIST], "removed": removed[:MAX_LIST], "changed": changed[:MAX_LIST],
                  "not_rechecked": not_rechecked[:MAX_LIST], "stale_exclusions": stale,
                  "truncated": any(len(x) > MAX_LIST for x in (added, removed, changed, not_rechecked)),
                  "sources": sources, "limitations": lims + ["Nothing was trusted, excluded or re-graded by this comparison."]}
        inv_id, ev_id = body.get("investigation_id"), None
        if inv_id:
            self.ctx.investigations.get(inv_id, with_snapshot=False)
            ev = self.ctx.evidence.add(kind="history.baseline_diff", source="sentinel.history", trust_class="machine_observation",
                                       investigation_id=inv_id, observed_at=result["generated_at"],
                                       data={k: result[k] for k in ("id", "baseline_id", "baseline_version", "baseline_status",
                                                                    "window_days", "counts", "added", "removed", "changed",
                                                                    "stale_exclusions")},
                                       limitations=result["limitations"],
                                       provenance={"source": "sentinel.history", "tool": "sentinel.history.baselines",
                                                   "tool_version": "1", "collected_at": result["generated_at"]})
            ev_id = ev["id"]
            result["evidence_id"] = ev_id
        self.ctx.db.execute("INSERT INTO hist_baseline_compare(id, baseline_id, investigation_id, evidence_id, result, digest, created_at)"
                            " VALUES (?,?,?,?,?,?,?)", (result["id"], bid, inv_id, ev_id, dumps(result), digest(result),
                                                        result["generated_at"]))
        return result

    def stale_exclusions(self, window_days):
        """Legacy exclusions (and active rule exceptions) that matched nothing recorded in the window."""
        db, since = self.ctx.db, _since(self.ctx, window_days)
        out = []
        try:
            excl = self.ctx.legacy.exclusions()
        except Exception:  # noqa: BLE001
            excl = None
        live_cov = db.scalar("SELECT 1 FROM hist_coverage WHERE source = 'live' AND end >= ? LIMIT 1", (since,))
        for e in excl or []:
            kind, val = e.get("kind"), str(e.get("value") or "")
            v = val.lower()
            last_any = last_win = None
            covered = bool(live_cov)
            if kind == "process":
                q = "SELECT MAX(last_seen) FROM hist_process WHERE (path_norm = ? OR lower(name) = ?)"
                args = (v, v)
            elif kind == "ip":
                q, args = "SELECT MAX(last_seen) FROM hist_conn WHERE lower(ra) = ?", (v,)
            elif kind == "host":
                if v.startswith("*."):
                    q = "SELECT MAX(last_seen) FROM hist_conn WHERE (lower(host) = ? OR lower(host) LIKE ? ESCAPE '\\')"
                    args = (v[2:], "%" + v[1:].replace("%", "\\%").replace("_", "\\_"))
                else:
                    q, args = "SELECT MAX(last_seen) FROM hist_conn WHERE lower(host) = ?", (v,)
            elif kind == "port" and v.isdigit():
                q = "SELECT MAX(last_seen) FROM hist_conn WHERE ((state = 'Listen' AND lp = ?) OR (state <> 'Listen' AND rp = ?))"
                args = (int(v), int(v))
            elif kind == "finding":
                mid = e.get("module")
                q = "SELECT MAX(last_seen) FROM hist_item WHERE module = ? AND (key = ? OR key LIKE ? ESCAPE '\\')"
                args = (mid, val, "% | " + val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_"))
                covered = bool(db.scalar("SELECT 1 FROM hist_scan WHERE module = ? AND status = 'done' AND finished >= ? LIMIT 1",
                                         (mid, since)))
            else:
                continue
            last_any = db.scalar(q, args)
            last_win = last_any if last_any and last_any >= since else None
            if last_win:
                continue
            status = "stale" if covered else "unverifiable"
            reason = (f"matched no recorded observation in the last {window_days} day(s)" if covered else
                      "its source was not recorded in the window (live recording off or module not run), so staleness is unknown")
            out.append({"type": "legacy_exclusion", "id": e.get("id"), "kind": kind, "value": val, "module": e.get("module"),
                        "status": status, "last_matched_at": last_any, "reason": reason})
        svc = self.ctx.services.get("rules")
        if svc is not None:
            try:
                excs = svc.list_exceptions(status="active", limit=200, offset=0)[0]
            except Exception:  # noqa: BLE001
                excs = []
            for x in excs:
                sha = ((x.get("match") or {}).get("sha256") or "").lower()
                seen = db.scalar("SELECT MAX(last_seen) FROM (SELECT last_seen FROM hist_file_version WHERE sha256 = ? UNION ALL"
                                 " SELECT last_seen FROM hist_process WHERE sha256 = ? UNION ALL SELECT last_seen FROM hist_item"
                                 " WHERE sha256 = ?)", (sha, sha, sha))
                if seen and seen >= since:
                    continue
                out.append({"type": "rule_exception", "id": x.get("id"), "kind": x.get("rule_id"), "value": sha, "module": None,
                            "status": "not_observed", "last_matched_at": seen, "expires_at": x.get("expires_at"),
                            "reason": "no recorded observation carried this SHA-256 in the window; hashes are known only from scans "
                                      "and artifact registrations, so this is weak evidence of staleness"})
        return out


def _diff(a, b):
    out = []
    flat_a, flat_b = _flat(a), _flat(b)
    for k in sorted(set(flat_a) | set(flat_b)):
        if flat_a.get(k) == flat_b.get(k):
            continue
        leaf = k.rsplit(".", 1)[-1]
        kind = ("hash_changed" if leaf.lower().replace("-", "") in ("sha256",) else
                "signature_changed" if leaf in ("signer", "sig_status", "Signer", "Publisher", "Verified") else
                "version_changed" if leaf.lower() in ("version", "date", "file version", "product version") else "changed")
        out.append({"field": k, "kind": kind, "before": flat_a.get(k), "after": flat_b.get(k)})
    return out


def _flat(d, prefix=""):
    out = {}
    for k, v in (d or {}).items():
        p = f"{prefix}{k}"
        if isinstance(v, dict):
            out.update(_flat(v, p + "."))
        else:
            out[p] = v
    return out
