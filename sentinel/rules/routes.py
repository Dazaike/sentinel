"""/api/v1 routes of the rules package (ledger §8 Rules block)."""
from sentinel.foundation.errors import ApiError, ValidationFailed
from sentinel.foundation.http import Response, page_params, paged

from .service import EVENT_TYPES, EXCEPTION_STATUSES, PROPOSAL_STATUSES

CREATE_SCHEMA = {
    "type": "object", "required": ["proposal"], "additionalProperties": False,
    "properties": {"proposal": {"type": "object"}, "source": {"type": "object"},
                   "investigation_id": {"type": "string", "pattern": r"^inv_[0-9a-f]{28}$"}},
}
EMPTY_SCHEMA = {"type": "object", "additionalProperties": False, "properties": {}}
ACCEPT_SCHEMA = {
    "type": "object", "required": ["preview_id"], "additionalProperties": False,
    "properties": {"approval_id": {"type": "string", "minLength": 1, "maxLength": 64},
                   "preview_id": {"type": "string", "minLength": 1, "maxLength": 64}},
}
REJECT_SCHEMA = {"type": "object", "additionalProperties": False,
                 "properties": {"reason": {"type": "string", "maxLength": 500}}}
ROLLBACK_SCHEMA = {"type": "object", "additionalProperties": False,
                   "properties": {"approval_id": {"type": "string", "minLength": 1, "maxLength": 64}}}
CREATE_MAX_BODY = 32 * 1024


def _enum_arg(req, name, allowed):
    v = req.arg(name)
    if v is not None and v not in allowed:
        raise ValidationFailed("invalid query parameter", [{"path": f"$.query.{name}", "code": "enum",
                                                           "message": "value is not one of the allowed values"}])
    return v


def _int_arg(req, name, default, lo, hi):
    v = req.arg(name)
    if v is None:
        return default
    if not v.isdigit() or not lo <= int(v) <= hi:
        raise ValidationFailed("invalid query parameter", [{"path": f"$.query.{name}", "code": "range",
                                                           "message": f"must be {lo}-{hi}"}])
    return int(v)


def _approval(req, action):
    aid = (req.body or {}).get("approval_id")
    if not aid:
        raise ApiError("approval_required", f"this action needs a {action} approval (POST /api/v1/approvals)",
                       details={"action": action})
    return aid


def register(router, ctx):
    svc = ctx.services["rules"]

    def catalog(req):
        return svc.rules_view()

    def events(req):
        after = _int_arg(req, "after", 0, 0, 10 ** 12)
        limit = _int_arg(req, "limit", 200, 1, 500)
        t = _enum_arg(req, "type", EVENT_TYPES)
        items, next_after = svc.events(after=after, limit=limit, types=[t] if t else None)
        return {**paged(items, limit, 0, None), "after": after, "next_after": next_after, "revision": svc.rule_revision()}

    def rule_get(req):
        svc.sweep(req.request_id)
        return svc.rule_detail(req.params["id"])

    def rollback(req):
        return {"exception": svc.rollback(req.params["id"], approval_id=_approval(req, "rules.rollback"),
                                          request_id=req.request_id)}

    def proposals_list(req):
        limit, offset = page_params(req)
        status = _enum_arg(req, "status", PROPOSAL_STATUSES)
        items, total = svc.list_proposals(status=status, investigation_id=req.arg("investigation_id"), limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    def proposals_create(req):
        return Response(201, svc.create_proposal(req.body, request_id=req.request_id))

    def proposal_get(req):
        svc.sweep(req.request_id)
        return svc.get_proposal(req.params["id"])

    def preview(req):
        return svc.preview(req.params["id"], request_id=req.request_id)

    def accept(req):
        return svc.accept(req.params["id"], approval_id=_approval(req, "rules.accept"), preview_id=req.body["preview_id"],
                          request_id=req.request_id)

    def reject(req):
        return svc.reject(req.params["id"], reason=(req.body or {}).get("reason", ""), request_id=req.request_id)

    def exceptions_list(req):
        limit, offset = page_params(req)
        status = _enum_arg(req, "status", EXCEPTION_STATUSES)
        items, total = svc.list_exceptions(status=status, rule_id=req.arg("rule_id"), limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    def exception_get(req):
        svc.sweep(req.request_id)
        return svc.get_exception(req.params["id"])

    router.get("/rules", catalog, name="rules.catalog")
    router.get("/rules/events", events, name="rules.events")
    router.get("/rules/:id", rule_get, name="rules.get")
    router.post("/rules/:id/rollback", rollback, name="rules.rollback", schema=ROLLBACK_SCHEMA)
    router.get("/rule-proposals", proposals_list, name="rules.proposals.list")
    router.post("/rule-proposals", proposals_create, name="rules.proposals.create", schema=CREATE_SCHEMA, max_body=CREATE_MAX_BODY)
    router.get("/rule-proposals/:id", proposal_get, name="rules.proposals.get")
    router.post("/rule-proposals/:id/preview", preview, name="rules.proposals.preview", schema=EMPTY_SCHEMA)
    router.post("/rule-proposals/:id/accept", accept, name="rules.proposals.accept", schema=ACCEPT_SCHEMA)
    router.post("/rule-proposals/:id/reject", reject, name="rules.proposals.reject", schema=REJECT_SCHEMA)
    router.get("/rule-exceptions", exceptions_list, name="rules.exceptions.list")
    router.get("/rule-exceptions/:id", exception_get, name="rules.exceptions.get")
