"""/api/v1 routes of the history package (ledger §8b History block)."""
import re

from sentinel.foundation.errors import ValidationFailed
from sentinel.foundation.http import Response, accepted, page_params, paged

from . import export as exp
from .baselines import SCOPES
from .graph import MAX_DEPTH, MAX_LIMIT, build_graph
from .service import DECISIONS
from .timeline import build_timeline, identity_history

APPROVAL_ID = {"type": "string", "pattern": r"^apv_[0-9a-f]{28}$"}
INV_ID = {"type": "string", "pattern": r"^inv_[0-9a-f]{28}$"}
EV_ID = {"type": "string", "pattern": r"^ev_[0-9a-f]{28}$"}
BASELINE_SCHEMA = {"type": "object", "required": ["name"], "additionalProperties": False, "properties": {
    "name": {"type": "string", "minLength": 1, "maxLength": 120},
    "scope": {"type": "array", "minItems": 1, "maxItems": len(SCOPES), "items": {"enum": list(SCOPES)}},
    "window_days": {"type": "integer", "minimum": 1, "maximum": 365},
    "notes": {"type": "string", "maxLength": 2000}}}
APPROVE_SCHEMA = {"type": "object", "additionalProperties": False, "properties": {"approval_id": APPROVAL_ID}}
COMPARE_SCHEMA = {"type": "object", "additionalProperties": False, "properties": {
    "window_days": {"type": "integer", "minimum": 1, "maximum": 365}, "investigation_id": INV_ID}}
REPLAY_SCHEMA = {"type": "object", "required": ["mode"], "additionalProperties": False, "properties": {
    "mode": {"enum": ["rules", "ai"]}, "provider_id": {"type": "string", "maxLength": 100},
    "model": {"type": "string", "maxLength": 200}, "ai_mode": {"enum": ["quick", "deep"]}, "approval_id": APPROVAL_ID,
    "reasoning": {"enum": ["off", "low", "medium", "high", "xhigh", "max"]},
    "budget": {"type": "object", "additionalProperties": False, "properties": {
        "max_cost": {"type": ["number", "null"], "minimum": 0}, "max_tokens": {"type": ["integer", "null"], "minimum": 1}}}}}
EXPORT_SCHEMA = {"type": "object", "required": ["format"], "additionalProperties": False, "properties": {
    "format": {"enum": list(exp.FORMATS)}, "include_raw": {"type": "boolean"}, "approval_id": APPROVAL_ID}}
WATCH_SCHEMA = {"type": "object", "required": ["name", "kind", "value"], "additionalProperties": False, "properties": {
    "name": {"type": "string", "minLength": 1, "maxLength": 120},
    "kind": {"enum": ["sha256", "path", "name", "ip", "host", "port", "signer"]},
    "value": {"type": ["string", "integer"], "maxLength": 1024}, "note": {"type": "string", "maxLength": 2000}}}
FP_SCHEMA = {"type": "object", "required": ["decision"], "additionalProperties": False, "properties": {
    "investigation_id": INV_ID, "decision": {"enum": list(DECISIONS)},
    "subject": {"type": "object", "additionalProperties": False, "properties": {
        "type": {"enum": ["process", "connection", "finding", "artifact", "file", "rule"]},
        "key": {"type": "string", "maxLength": 1000}, "label": {"type": "string", "maxLength": 300}}},
    "rule_id": {"type": "string", "pattern": r"^[a-z0-9_.]{1,120}$"}, "note": {"type": "string", "maxLength": 4000},
    "evidence_refs": {"type": "array", "maxItems": 50, "items": EV_ID},
    "supersedes": {"type": "string", "pattern": r"^hfp_[0-9a-f]{28}$"}}}
CLEANUP_SCHEMA = {"type": "object", "additionalProperties": False, "properties": {
    "approval_id": APPROVAL_ID, "before": {"type": "string", "pattern": r"^\d{4}-\d{2}-\d{2}$"}}}
EMPTY = {"type": "object", "additionalProperties": False, "properties": {}}


def _int_arg(req, name, default, lo, hi):
    raw = req.arg(name)
    if raw is None:
        return default
    if not re.fullmatch(r"\d{1,6}", raw) or not lo <= int(raw) <= hi:
        raise ValidationFailed("invalid query parameter", [{"path": f"$.query.{name}", "code": "range", "message": f"must be {lo}-{hi}"}])
    return int(raw)


def register(router, ctx):
    svc = ctx.services["history"]

    def timeline(req):
        limit, offset = page_params(req)
        window = _int_arg(req, "window_s", 120, 0, 86400)
        s, items, gaps, lims = build_timeline(ctx, req.params["id"], window_s=window)
        return {"schema_version": 1, "investigation_id": req.params["id"],
                "identity": {"type": s["type"], "key": s["key"] or s["conn_key"] or s["item_key"], "quality": s["quality"],
                             "pid": s["pid"], "created": s["created"], "created_utc": s["created_utc"]},
                "items": items[offset:offset + limit], "gaps": gaps, "page": {"limit": limit, "offset": offset, "total": len(items)},
                "limitations": lims}

    def history(req):
        return identity_history(ctx, req.params["id"])

    def graph(req):
        depth = _int_arg(req, "depth", 2, 1, MAX_DEPTH)
        limit = _int_arg(req, "limit", 100, 1, MAX_LIMIT)
        return build_graph(ctx, req.params["id"], depth=depth, limit=limit)

    def baselines_list(req):
        limit, offset = page_params(req)
        status = req.arg("status")
        if status and status not in ("draft", "approved", "superseded"):
            raise ValidationFailed("invalid status", [{"path": "$.query.status", "code": "enum", "message": "draft, approved or superseded"}])
        items, total = svc.baselines.list(status=status, limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    def baselines_create(req):
        return Response(201, svc.baselines.create(req.body, request_id=req.request_id))

    def baseline_items(req):
        limit, offset = page_params(req)
        items, total = svc.baselines.items(req.params["id"], limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    def replay(req):
        b = req.body
        if b["mode"] == "rules":
            job, est, rec = svc.replays.start_rules(req.params["id"], request_id=req.request_id)
        else:
            job, est, rec = svc.replays.start_ai(req.params["id"], b, request_id=req.request_id)
        resp = accepted(job, est)
        resp.body["replay"] = rec
        return resp

    def export(req):
        b = req.body
        return exp.export(ctx, req.params["id"], b["format"], include_raw=bool(b.get("include_raw")), approval_id=b.get("approval_id"),
                          request_id=req.request_id)

    def watch_list(req):
        limit, offset = page_params(req)
        items, total = svc.list_watch(include_deleted=req.arg("include_deleted") == "true", limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    def watch_create(req):
        return Response(201, svc.create_watch(req.body, request_id=req.request_id))

    def hits(req):
        limit, offset = page_params(req)
        after = _int_arg(req, "after", 0, 0, 10 ** 6 - 1)
        items, total = svc.list_hits(watchlist_id=req.arg("watchlist_id"), after=after, limit=limit, offset=offset)
        out = paged(items, limit, offset, total)
        out["next_after"] = max([i["seq"] for i in items] + [after])
        return out

    def fp_list(req):
        limit, offset = page_params(req)
        items, total = svc.list_reviews(investigation_id=req.arg("investigation_id"), rule_id=req.arg("rule_id"),
                                        decision=req.arg("decision"), limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    def fp_create(req):
        return Response(201, svc.add_review(req.body, request_id=req.request_id))

    router.get("/investigations/:id/timeline", timeline, name="history.timeline")
    router.get("/investigations/:id/history", history, name="history.history")
    router.get("/investigations/:id/graph", graph, name="history.graph")
    router.get("/baselines", baselines_list, name="history.baselines.list")
    router.post("/baselines", baselines_create, name="history.baselines.create", schema=BASELINE_SCHEMA)
    router.get("/baselines/:id", lambda req: svc.baselines.get(req.params["id"]), name="history.baselines.get")
    router.get("/baselines/:id/items", baseline_items, name="history.baselines.items")
    router.post("/baselines/:id/approve", lambda req: svc.baselines.approve(req.params["id"], req.body.get("approval_id"),
                                                                            request_id=req.request_id),
                name="history.baselines.approve", schema=APPROVE_SCHEMA)
    router.post("/baselines/:id/compare", lambda req: svc.baselines.compare(req.params["id"], req.body, request_id=req.request_id),
                name="history.baselines.compare", schema=COMPARE_SCHEMA)
    router.post("/investigations/:id/replay", replay, name="history.replay", schema=REPLAY_SCHEMA)
    router.get("/replays/:id", lambda req: svc.replays.get(req.params["id"]), name="history.replays.get")
    router.post("/investigations/:id/export", export, name="history.export", schema=EXPORT_SCHEMA)
    router.get("/watchlists", watch_list, name="history.watchlists.list")
    router.post("/watchlists", watch_create, name="history.watchlists.create", schema=WATCH_SCHEMA)
    router.post("/watchlists/:id/delete", lambda req: svc.delete_watch(req.params["id"], request_id=req.request_id),
                name="history.watchlists.delete", schema=EMPTY)
    router.get("/watchlists/hits", hits, name="history.watchlists.hits")
    router.get("/detectors/health", lambda req: svc.health(), name="history.detectors.health")
    router.get("/fp-reviews", fp_list, name="history.fp_reviews.list")
    router.post("/fp-reviews", fp_create, name="history.fp_reviews.create", schema=FP_SCHEMA)
    router.get("/storage", lambda req: svc.storage(), name="history.storage")
    router.post("/storage/cleanup", lambda req: svc.cleanup(req.body, request_id=req.request_id), name="history.storage.cleanup",
                schema=CLEANUP_SCHEMA)
