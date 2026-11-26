"""History service: recorder, baselines, replays, watchlists, false-positive journal, detector health and storage."""
import ipaddress
import logging
import os
import re
from datetime import datetime, timedelta, timezone

from sentinel.foundation.errors import ApiError, Conflict, NotFound, ValidationFailed
from sentinel.foundation.policy import Binding
from sentinel.foundation.util import digest, dumps, iso, loads, new_id

from .baselines import Baselines
from .common import epoch_of, path_norm, sha_or_none
from .recorder import GAP_S, Recorder, dump_stats
from .replay import Replays
from .timeline import fp_out, hit_out

log = logging.getLogger("sentinel.history.service")

DECISIONS = ("false_positive", "true_positive", "benign_expected", "needs_more_info", "inconclusive")
CLEANUP_TABLES = (("hist_event", "COALESCE(at, recorded_at)"), ("hist_coverage", "end"), ("hist_watch_hit", "at"),
                  ("hist_process", "last_seen"), ("hist_conn", "last_seen"), ("hist_item", "last_seen"),
                  ("hist_file_version", "last_seen"), ("hist_scan", "COALESCE(finished, recorded_at)"),
                  ("hist_baseline_compare", "created_at"))
KEPT_TABLES = ("hist_baseline", "hist_fp_review", "hist_replay", "hist_export")
CLEANUP_PARAMS_SCHEMA = {"type": "object", "additionalProperties": False,
                         "properties": {"before": {"type": "string", "pattern": r"^\d{4}-\d{2}-\d{2}$"}}}
HOST_RE = re.compile(r"^(\*\.)?([a-z0-9-]{1,63}\.)*[a-z0-9-]{1,63}$")
# QA-50: a '*.' wildcard must keep a registrable label beyond the public suffix, or it watches a whole registry like
# '*.com'. Built-in approximation of the multi-label public suffixes (no Public Suffix List download): a generic
# second-level label under a two-letter country TLD (co.uk, com.au, ne.jp, org.br, ...) plus a few shared hosting suffixes.
PUBLIC_SLDS = frozenset({"ac", "biz", "co", "com", "edu", "gen", "go", "gob", "gouv", "gov", "govt", "gv", "ind", "info",
                         "int", "ltd", "me", "mil", "ne", "net", "nhs", "nic", "nom", "or", "org", "plc", "sch"})
PUBLIC_SUFFIXES = frozenset({"github.io", "githubusercontent.com", "blogspot.com", "appspot.com", "herokuapp.com",
                             "azurewebsites.net", "cloudfront.net", "firebaseapp.com", "netlify.app", "vercel.app",
                             "pages.dev", "workers.dev", "web.app"})
CLEANUP_TARGET = {"scope": "history"}
NAME_RE = re.compile(r"^[^\\/:*?\"<>|]{1,260}$")


def _public_suffix(rest):
    """True when ``rest`` (a host without its '*.' prefix) is a single label or a known multi-label public suffix."""
    labels = rest.split(".")
    if len(labels) < 2 or rest in PUBLIC_SUFFIXES:
        return True
    return len(labels) == 2 and labels[0] in PUBLIC_SLDS and len(labels[1]) == 2 and labels[1].isalpha()


class HistoryService:
    def __init__(self, ctx, *, start_worker=True):
        self.ctx = ctx
        self.recorder = Recorder(ctx, start=start_worker)
        self.baselines = Baselines(ctx, self.recorder)
        self.replays = Replays(ctx)

    def close(self, timeout=10.0):
        """Called by ``App.close()`` before ``jobs.shutdown()``/``db.close_all()``: stop the recorder worker and join it
        (bounded), so no history thread uses its database connection while it is being closed."""
        if not self.recorder.stop(timeout):
            log.warning("history recorder did not stop within %ss", timeout)

    # ---------------------------------------------------------------- watchlists

    def _norm_watch(self, kind, value):
        v = (value or "").strip()
        err = None
        if kind == "sha256":
            v = sha_or_none(v) or ""
            err = None if v else "must be a 64-character hex SHA-256"
        elif kind == "path":
            if not re.match(r"^[A-Za-z]:\\", v) or "*" in v or "?" in v:
                err = "must be an exact absolute path (no wildcards)"
            v = path_norm(v) or ""
        elif kind == "name":
            err = None if NAME_RE.match(v) and "*" not in v else "must be an exact file name (no wildcards or separators)"
            v = v.lower()
        elif kind == "ip":
            try:
                v = str(ipaddress.ip_address(v)).lower()
            except ValueError:
                err = "must be an IP address"
        elif kind == "host":
            v = v.lower().rstrip(".")
            # a '*.' wildcard must leave a registrable name: '*.com', '*.co.uk' would watch a whole registry (QA-30/50)
            ok = HOST_RE.match(v) and (not _public_suffix(v[2:]) if v.startswith("*.") else v.count(".") >= 1)
            err = None if ok else ("must be a host name; only a leading '*.' wildcard followed by a registrable name "
                                   "(not a public suffix such as 'com' or 'co.uk') is allowed")
        elif kind == "port":
            err = None if v.isdigit() and 0 < int(v) < 65536 else "must be a port number 1-65535"
            v = str(int(v)) if not err else v
        elif kind == "signer":
            err = None if 0 < len(v) <= 300 and "*" not in v else "must be an exact signer name (no wildcards)"
            v = v.lower()
        if err:
            raise ValidationFailed("invalid watchlist entry", [{"path": "$.value", "code": "invalid", "message": err}])
        return v

    def create_watch(self, body, *, request_id=None):
        kind = body["kind"]
        vn = self._norm_watch(kind, str(body["value"]))
        if self.ctx.db.scalar("SELECT 1 FROM hist_watchlist WHERE kind = ? AND value_norm = ? AND deleted_at IS NULL", (kind, vn)):
            raise Conflict("an active watchlist entry with this value exists", {"reason": "duplicate"})
        wid, now = new_id("hwl"), iso(self.ctx.clock.now())
        self.ctx.db.execute("INSERT INTO hist_watchlist(id, name, kind, value, value_norm, note, created_at) VALUES (?,?,?,?,?,?,?)",
                            (wid, body["name"].strip(), kind, str(body["value"]).strip(), vn, body.get("note") or "", now))
        self.recorder.invalidate_watchlists()
        retro = self.recorder.retro_watch(wid, kind, vn)
        self.ctx.audit.record("system", "history.watchlist.create", actor="user", target=wid, request_id=request_id,
                              details={"kind": kind, "retroactive_hits": retro})
        return {**self.get_watch(wid), "retroactive_hits": retro}

    def get_watch(self, wid):
        r = self.ctx.db.query_one("SELECT w.*, (SELECT COUNT(*) FROM hist_watch_hit h WHERE h.watchlist_id = w.id) AS hits,"
                                  " (SELECT MAX(at) FROM hist_watch_hit h WHERE h.watchlist_id = w.id) AS last_hit_at"
                                  " FROM hist_watchlist w WHERE id = ?", (wid,))
        if not r:
            raise NotFound("watchlist entry")
        return self._watch_out(r)

    @staticmethod
    def _watch_out(r):
        return {"schema_version": 1, "id": r["id"], "name": r["name"], "kind": r["kind"], "value": r["value"],
                "note": r["note"], "created_at": r["created_at"], "deleted_at": r["deleted_at"],
                "status": "deleted" if r["deleted_at"] else "active", "hits": r["hits"], "last_hit_at": r["last_hit_at"],
                "notification": "local only (rows readable via GET /watchlists/hits); no lookups, no AI"}

    def list_watch(self, *, include_deleted=False, limit=50, offset=0):
        w = "" if include_deleted else " WHERE deleted_at IS NULL"
        total = self.ctx.db.scalar(f"SELECT COUNT(*) FROM hist_watchlist{w}")
        rows = self.ctx.db.query("SELECT w.*, (SELECT COUNT(*) FROM hist_watch_hit h WHERE h.watchlist_id = w.id) AS hits,"
                                 " (SELECT MAX(at) FROM hist_watch_hit h WHERE h.watchlist_id = w.id) AS last_hit_at"
                                 f" FROM hist_watchlist w{w} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?", (limit, offset))
        return [self._watch_out(r) for r in rows], total

    def delete_watch(self, wid, *, request_id=None):
        w = self.get_watch(wid)
        if w["deleted_at"]:
            raise Conflict("watchlist entry already deleted", {"reason": "deleted"})
        self.ctx.db.execute("UPDATE hist_watchlist SET deleted_at = ? WHERE id = ?", (iso(self.ctx.clock.now()), wid))
        self.recorder.invalidate_watchlists()
        self.ctx.audit.record("system", "history.watchlist.delete", actor="user", target=wid, request_id=request_id)
        return self.get_watch(wid)

    def list_hits(self, *, watchlist_id=None, after=0, limit=50, offset=0):
        where, params = ["seq > ?"], [int(after)]
        if watchlist_id:
            where.append("watchlist_id = ?")
            params.append(watchlist_id)
        w = " WHERE " + " AND ".join(where)
        total = self.ctx.db.scalar(f"SELECT COUNT(*) FROM hist_watch_hit{w}", params)
        rows = self.ctx.db.query(f"SELECT * FROM hist_watch_hit{w} ORDER BY seq DESC LIMIT ? OFFSET ?", [*params, limit, offset])
        return [hit_out(r) for r in rows], total

    # ---------------------------------------------------------------- false-positive journal

    def add_review(self, body, *, request_id=None):
        inv_id = body.get("investigation_id")
        refs = body.get("evidence_refs") or []
        if inv_id:
            self.ctx.investigations.get(inv_id, with_snapshot=False)
        for i, ref in enumerate(refs):
            try:
                ev = self.ctx.evidence.get(ref)
            except NotFound:
                raise ValidationFailed("unknown evidence", [{"path": f"$.evidence_refs[{i}]", "code": "unknown_evidence",
                                                            "message": "evidence not found"}]) from None
            if inv_id and ev["investigation_id"] != inv_id:
                raise ValidationFailed("evidence belongs to another investigation",
                                       [{"path": f"$.evidence_refs[{i}]", "code": "foreign_evidence", "message": "not in this investigation"}])
        if not inv_id and not body.get("subject"):
            raise ValidationFailed("review needs a subject", [{"path": "$.subject", "code": "required",
                                                               "message": "investigation_id or subject is required"}])
        sup = body.get("supersedes")
        if sup and not self.ctx.db.scalar("SELECT 1 FROM hist_fp_review WHERE id = ?", (sup,)):
            raise ValidationFailed("unknown review", [{"path": "$.supersedes", "code": "unknown_review", "message": "review not found"}])
        rid, now = new_id("hfp"), iso(self.ctx.clock.now())
        self.ctx.db.execute("INSERT INTO hist_fp_review(id, investigation_id, subject, rule_id, decision, note, evidence_refs, supersedes,"
                            " actor, request_id, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                            (rid, inv_id, dumps(body.get("subject") or {}), body.get("rule_id"), body["decision"], body.get("note") or "",
                             dumps(refs), sup, "user", request_id, now))
        self.ctx.audit.record("investigation", "history.fp_review", actor="user", target=inv_id or rid, request_id=request_id,
                              details={"review_id": rid, "decision": body["decision"], "rule_id": body.get("rule_id")})
        return fp_out(self.ctx.db.query_one("SELECT * FROM hist_fp_review WHERE id = ?", (rid,)))

    def list_reviews(self, *, investigation_id=None, rule_id=None, decision=None, limit=50, offset=0):
        where, params = [], []
        for col, val in (("investigation_id", investigation_id), ("rule_id", rule_id), ("decision", decision)):
            if val:
                where.append(f"{col} = ?")
                params.append(val)
        w = (" WHERE " + " AND ".join(where)) if where else ""
        total = self.ctx.db.scalar(f"SELECT COUNT(*) FROM hist_fp_review{w}", params)
        rows = self.ctx.db.query(f"SELECT * FROM hist_fp_review{w} ORDER BY seq DESC LIMIT ? OFFSET ?", [*params, limit, offset])
        return [fp_out(r) for r in rows], total

    # ---------------------------------------------------------------- detector health / coverage

    def health(self, *, window_h=24):
        ctx, db = self.ctx, self.ctx.db
        self.recorder.sync_modules()
        now = ctx.clock.now()
        since = iso(now - timedelta(hours=window_h))
        stats = dump_stats(self.recorder)
        detectors = []
        cov = db.query("SELECT start, end, ticks, errors, last_error FROM hist_coverage WHERE source = 'live' AND end >= ? ORDER BY start",
                       (since,))
        last = db.query_one("SELECT end, errors, last_error FROM hist_coverage WHERE source = 'live' ORDER BY id DESC LIMIT 1")
        covered = sum(max(0.0, epoch_of(r["end"]) - max(epoch_of(r["start"]), epoch_of(since))) for r in cov)
        gaps = [{"from": a["end"], "to": b["start"], "seconds": round(epoch_of(b["start"]) - epoch_of(a["end"]), 3)}
                for a, b in zip(cov, cov[1:]) if epoch_of(b["start"]) - epoch_of(a["end"]) > GAP_S]
        age = (now.timestamp() - epoch_of(last["end"])) if last else None
        if not last:
            status, reason = "never", ("no live snapshot has been recorded; the history hook is not wired into server.py or "
                                       "recording is disabled")
        elif age > 120:
            status, reason = "stale", f"last live snapshot recorded {int(age)} s ago"
        elif last["errors"]:
            status, reason = "degraded", "the live collector reported errors"
        else:
            status, reason = "ok", ""
        detectors.append({"id": "live", "kind": "monitor", "name": "Live process/connection monitor", "status": status, "reason": reason,
                          "last_observed_at": last["end"] if last else None, "coverage_ratio": round(covered / (window_h * 3600), 6),
                          "covered_seconds": round(covered, 3),
                          "window_hours": window_h, "intervals": len(cov), "gaps": gaps[-50:],
                          "errors": sum(r["errors"] for r in cov), "last_error": next((r["last_error"] for r in reversed(cov)
                                                                                         if r["last_error"]), None),
                          "recorder": stats})
        sig = db.query_one("SELECT COUNT(*) AS n, SUM(CASE WHEN sig_status IS NULL THEN 1 ELSE 0 END) AS missing FROM hist_process"
                           " WHERE last_seen >= ? AND path IS NOT NULL", (since,))
        detectors.append({"id": "signatures", "kind": "monitor", "name": "Authenticode checks of running images",
                          "status": "unknown" if not sig["n"] else ("ok" if not sig["missing"] else "partial"),
                          "reason": "derived from recorded processes: share of processes with a path but no signature result",
                          "processes": sig["n"], "without_signature": sig["missing"] or 0})
        try:
            mids = list(ctx.legacy.module_ids())
        except Exception:  # noqa: BLE001 - legacy not attached
            mids = []
        mids += [r["module"] for r in db.query("SELECT DISTINCT module FROM hist_scan ORDER BY module") if r["module"] not in mids]
        for mid in mids:
            rows = db.query("SELECT * FROM hist_scan WHERE module = ? ORDER BY COALESCE(finished, recorded_at) DESC LIMIT 10", (mid,))
            last = rows[0] if rows else None
            ok = next((r for r in rows if r["status"] == "done"), None)
            if not last:
                st, why = "never", "no finished scan recorded"
            elif last["status"] == "error":
                st, why = "error", last["error"] or "scan failed"
            else:
                st, why = "ok", ""
            detectors.append({"id": f"module:{mid}", "kind": "scan", "name": mid, "status": st, "reason": why,
                              "last_finished_at": last["finished"] if last else None,
                              "last_success_at": ok["finished"] if ok else None, "ran_elevated": None if not last or
                              last["ran_elevated"] is None else bool(last["ran_elevated"]),
                              "items": last["item_count"] if last else None, "items_truncated": bool(last["items_truncated"]) if last else False,
                              "runs_recorded": db.scalar("SELECT COUNT(*) FROM hist_scan WHERE module = ?", (mid,)),
                              "recent": [{"finished_at": r["finished"], "status": r["status"], "flag_counts": loads(r["flag_counts"], {})}
                                         for r in rows]})
        hook = self.recorder.stats["live_calls"] > 0
        return {"schema_version": 1, "generated_at": iso(now), "detectors": detectors,
                "hooks": {"live": hook, "module": self.recorder.stats["module_calls"] > 0},
                "limitations": ["Health is derived from what the history recorder saw; it cannot see collectors that never "
                                "report (e.g. a stopped server).",
                                "Scan modules run only when the user starts them; 'never' is not a failure."]}

    # ---------------------------------------------------------------- storage / retention

    def _cutoff(self, before):
        if before:
            try:
                d = datetime.strptime(before, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            except ValueError:
                raise ValidationFailed("invalid date", [{"path": "$.before", "code": "format", "message": "YYYY-MM-DD"}]) from None
        else:
            days = int(self.ctx.settings.get("history.retention_days"))
            n = self.ctx.clock.now() - timedelta(days=days)
            d = datetime(n.year, n.month, n.day, tzinfo=timezone.utc)
        return iso(d)

    def _eligible(self, cutoff):
        return {t: self.ctx.db.scalar(f"SELECT COUNT(*) FROM {t} WHERE {col} < ?", (cutoff,)) for t, col in CLEANUP_TABLES}

    def storage(self):
        db = self.ctx.db
        path = os.path.join(self.ctx.config.data_dir, "sentinel.db")
        size = lambda p: os.path.getsize(p) if os.path.exists(p) else 0  # noqa: E731
        tables = []
        for t, col in CLEANUP_TABLES:
            r = db.query_one(f"SELECT COUNT(*) AS n, MIN({col}) AS oldest, MAX({col}) AS newest FROM {t}")
            tables.append({"name": t, "rows": r["n"], "oldest": r["oldest"], "newest": r["newest"], "cleanup": "retention"})
        for t in KEPT_TABLES:
            tables.append({"name": t, "rows": db.scalar(f"SELECT COUNT(*) FROM {t}"), "cleanup": "never"})
        page = db.scalar("PRAGMA page_size") or 0
        free = db.scalar("PRAGMA freelist_count") or 0
        try:
            du = __import__("shutil").disk_usage(self.ctx.config.data_dir)
            disk = {"total_bytes": du.total, "free_bytes": du.free}
        except OSError:
            disk = None
        cutoff = self._cutoff(None)
        return {"schema_version": 1, "generated_at": iso(self.ctx.clock.now()),
                "database": {"size_bytes": size(path), "wal_bytes": size(path + "-wal"), "free_pages_bytes": page * free,
                             "note": "Shared Sentinel database (all packages)."},
                "disk": disk, "tables": tables,
                "retention": {"days": self.ctx.settings.get("history.retention_days"), "setting": "history.retention_days",
                              "cutoff": cutoff, "eligible": self._eligible(cutoff)},
                "cleanup": {"route": "POST /api/v1/storage/cleanup", "approval_action": "history.storage_cleanup",
                            "approval_request": {"action": "history.storage_cleanup", "target": {"scope": "history"},
                                                 "params": {"before": cutoff[:10]}, "confirm": True}},
                "limitations": ["Only recorded history rows older than the cutoff are deleted. Evidence, investigations, audit, "
                                "baselines, the false-positive journal, replays and the export log are never deleted.",
                                "Deleted rows free pages inside the database file; the file does not shrink until SQLite reuses them."]}

    def bind_cleanup(self, ctx, target, params):
        if target != CLEANUP_TARGET:
            raise ValidationFailed("invalid approval target", [{"path": "$.target", "code": "invalid",
                                                               "message": 'target must be exactly {"scope": "history"}'}])
        cutoff = self._cutoff((params or {}).get("before"))
        if cutoff > iso(ctx.clock.now()):
            raise ValidationFailed("cutoff in the future", [{"path": "$.params.before", "code": "range", "message": "must be in the past"}])
        counts = self._eligible(cutoff)
        return Binding(target_digest=digest({"cutoff": cutoff, "counts": counts}), scope="history.storage",
                       preview={"cutoff": cutoff, "rows_to_delete": counts, "total": sum(counts.values()), "kept_tables": list(KEPT_TABLES),
                                "warning": "Recorded history older than the cutoff is permanently deleted."})

    def cleanup(self, body, *, request_id=None):
        approval_id = body.get("approval_id")
        params = {"before": body["before"]} if body.get("before") else {}
        cutoff = self._cutoff(params.get("before"))
        if not approval_id:
            raise ApiError("approval_required", "cleanup deletes data and requires a history.storage_cleanup approval",
                           details={"approval_request": {"action": "history.storage_cleanup", "target": dict(CLEANUP_TARGET),
                                                         "params": {"before": cutoff[:10]}, "confirm": True}})
        self.ctx.approvals.consume(approval_id, action="history.storage_cleanup", target=dict(CLEANUP_TARGET), params=params,
                                   request_id=request_id)
        deleted = {}
        with self.recorder._lock, self.ctx.db.transaction() as conn:
            for t, col in CLEANUP_TABLES:
                deleted[t] = conn.execute(f"DELETE FROM {t} WHERE {col} < ?", (cutoff,)).rowcount
        self.recorder._cov.clear()
        self.recorder._procs.clear()
        self.recorder._conns.clear()
        self.recorder._hash.clear()
        self.ctx.audit.record("system", "history.storage.cleanup", actor="user", target="history", request_id=request_id,
                              details={"cutoff": cutoff, "deleted": deleted, "approval_id": approval_id})
        return {"schema_version": 1, "cutoff": cutoff, "deleted": deleted, "total": sum(deleted.values()),
                "completed_at": iso(self.ctx.clock.now())}
