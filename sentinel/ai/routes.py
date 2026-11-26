"""/api/v1 routes of the AI package (LEDGER §8 AI block). Long work returns 202 jobs.

Approval consumption for cloud transfers happens here, in the feature endpoints, before a job is queued; jobs only
verify (never consume) and model output never touches approvals.
"""
from sentinel.foundation.errors import ApiError, ValidationFailed
from sentinel.foundation.http import Response, accepted, page_params, paged

from . import estimate as est
from . import schemas
from .service import budget_error

KINDS = ("ai.explain", "ai.chat", "ai.compare")


def _required(path, message):
    return ValidationFailed(message, [{"path": path, "code": "required", "message": "is required"}])


def register(router, ctx, svc):
    # -- providers

    def providers_list(req):
        limit, offset = page_params(req)
        items = [svc.providers.public(p) for p in svc.providers.list()]
        return paged(items[offset:offset + limit], limit, offset, len(items))

    def providers_upsert(req):
        p, notes = svc.providers.upsert(req.body, request_id=req.request_id)
        return Response(200 if req.body.get("id") else 201, {**svc.providers.public(p), "notes": notes})

    def provider_get(req):
        return svc.providers.public(svc.providers.get(req.params["id"]))

    def provider_delete(req):
        svc.providers.delete(req.params["id"], request_id=req.request_id)
        return {"id": req.params["id"], "deleted": True}

    def provider_job(req, job_type):
        p = svc.providers.get(req.params["id"])
        if not p["enabled"]:
            raise ApiError("feature_unavailable", "this provider is disabled", details={"feature": "ai.provider", "reason": "disabled"})
        svc.check_reachable(p)
        job, _ = ctx.jobs.submit(job_type, {"provider_id": p["id"]}, timeout_s=p["timeout_s"] + 30, actor="user",
                                 request_id=req.request_id)
        return job, {"seconds": None, "locality": p["locality"], "requires_approval": False,
                     "sends": "GET {endpoint}/models (no evidence, no tokens)"}

    def models_discover(req):
        """User-initiated discovery (POST: a GET never causes egress). No evidence leaves, so no approval; audited."""
        job, estimate_ = provider_job(req, "ai.models")
        ctx.audit.record("outbound", "ai.models.discover", actor="user", target=req.params["id"], request_id=req.request_id,
                         details={"job_id": job["id"], "locality": estimate_["locality"]})
        return accepted(job, estimate_)

    router.get("/providers", providers_list, name="ai.providers.list")
    router.post("/providers", providers_upsert, name="ai.providers.upsert", schema=schemas.PROVIDER, max_body=16 * 1024)
    router.get("/providers/:id", provider_get, name="ai.providers.get")
    router.post("/providers/:id/delete", provider_delete, name="ai.providers.delete", schema=schemas.EMPTY)
    router.get("/providers/:id/models", lambda req: svc.stored_models(req.params["id"]), name="ai.providers.models")
    router.post("/providers/:id/models", models_discover, name="ai.providers.models.discover", schema=schemas.EMPTY)
    router.post("/providers/:id/test", lambda req: accepted(*provider_job(req, "ai.test")), name="ai.providers.test",
                schema=schemas.EMPTY)

    # -- analysis

    def estimate(req):
        b = req.body
        inv_id = b["investigation_id"]
        ctx.investigations.get(inv_id, with_snapshot=False)
        op, mode, budget = b.get("operation") or "explain", b.get("mode") or "quick", est.normalize_budget(b.get("budget"))
        if op == "compare":
            if not b.get("targets"):
                raise _required("$.targets", "compare estimates need targets")
            plans = []
            for t in b["targets"]:
                p, model = svc.provider_for_use(t["provider_id"], t.get("model"))
                plans.append(svc.plan("explain", inv_id, p, model, mode, budget))
            items = [svc.estimate(pl) for pl in plans]
            cloud = [pl for pl in plans if pl.locality == "cloud"]
            params = {"operation": "compare", "targets": [{"provider_id": pl.provider["id"], "model": pl.model} for pl in plans],
                      "mode": mode, "budget": budget}
            known = all(i["price_known"] for i in items)
            return {"estimate": {
                "operation": "compare", "targets": items, "input_tokens": sum(i["input_tokens"] for i in items),
                "output_tokens": sum(i["output_tokens"] for i in items),
                "cost": round(sum(i["cost"] for i in items), 6) if known else None, "price_known": known, "currency": "USD",
                "seconds": None, "locality": "cloud" if len(cloud) == len(plans) else ("mixed" if cloud else "local"),
                "requires_approval": bool(cloud), "approval_action": "ai.cloud_transfer" if cloud else None,
                "approval_request": {"action": "ai.cloud_transfer", "target": {"investigation_id": inv_id}, "params": params,
                                     "confirm": True} if cloud else None,
                "transfer_preview": svc.transfer_preview(cloud[0]) if cloud else items[0]["transfer_preview"],
                "limitations": ["Each target is estimated independently; see targets."]}}
        if not b.get("provider_id"):
            raise _required("$.provider_id", "provider_id is required")
        if op == "chat" and not b.get("message"):
            raise _required("$.message", "chat estimates need the message")
        p, model = svc.provider_for_use(b["provider_id"], b.get("model"))
        kw = {"message": b.get("message"), "history_ids": svc.current_history_ids(inv_id)} if op == "chat" else {}
        return {"estimate": svc.estimate(svc.plan(op, inv_id, p, model, mode, budget, **kw))}

    def explain(req):
        b = req.body
        inv_id = b["investigation_id"]
        ctx.investigations.get(inv_id, with_snapshot=False)
        p, model = svc.provider_for_use(b["provider_id"], b.get("model"))
        mode, budget = b.get("mode") or "quick", est.normalize_budget(b.get("budget"))
        plan = svc.plan("explain", inv_id, p, model, mode, budget)
        approval_id = None
        if not svc.cache_lookup(plan.cache_key):
            svc.check_reachable(p)
            if plan.budget_error:
                raise budget_error(plan.budget_error)
            if p["locality"] == "cloud":
                params = svc.canonical_params("explain", p["id"], model, mode, budget)
                svc.consume_cloud_approval(b.get("approval_id"), inv_id, params, request_id=req.request_id)
                approval_id = b["approval_id"]
        estimate_ = svc.estimate(plan)
        job, _ = ctx.jobs.submit("ai.explain", {"investigation_id": inv_id, "provider_id": p["id"], "model": model, "mode": mode,
                                                "budget": budget, "approval_id": approval_id},
                                 investigation_id=inv_id, timeout_s=svc.job_timeout(p), actor="user", request_id=req.request_id)
        return accepted(job, estimate_)

    def compare(req):
        b = req.body
        inv_id = b["investigation_id"]
        ctx.investigations.get(inv_id, with_snapshot=False)
        mode, budget = b.get("mode") or "quick", est.normalize_budget(b.get("budget"))
        plans, seen = [], set()
        for t in b["targets"]:
            p, model = svc.provider_for_use(t["provider_id"], t.get("model"))
            if (p["id"], model) in seen:
                raise ValidationFailed("duplicate compare target",
                                       [{"path": "$.targets", "code": "duplicate", "message": f"{p['id']}:{model}"}])
            seen.add((p["id"], model))
            plan = svc.plan("explain", inv_id, p, model, mode, budget)
            if not svc.cache_lookup(plan.cache_key):
                svc.check_reachable(p)
                if plan.budget_error:
                    raise budget_error(plan.budget_error, provider_id=p["id"], model=model)
            plans.append(plan)
        targets = [{"provider_id": pl.provider["id"], "model": pl.model} for pl in plans]
        approval_id = None
        if any(pl.locality == "cloud" for pl in plans):
            params = {"operation": "compare", "targets": targets, "mode": mode, "budget": budget}
            svc.consume_cloud_approval(b.get("approval_id"), inv_id, params, request_id=req.request_id)
            approval_id = b["approval_id"]
        job, _ = ctx.jobs.submit("ai.compare", {"investigation_id": inv_id, "targets": targets, "mode": mode, "budget": budget,
                                                "approval_id": approval_id},
                                 investigation_id=inv_id, timeout_s=sum(svc.job_timeout(pl.provider) for pl in plans),
                                 actor="user", request_id=req.request_id)
        return accepted(job, {"targets": [svc.estimate(pl) for pl in plans]})

    def analysis_get(req):
        return svc.get_analysis(req.params["id"])

    def analysis_list(req):
        limit, offset = page_params(req)
        kind = req.arg("kind")
        if kind is not None and kind not in KINDS:
            raise ValidationFailed("unknown kind", [{"path": "$.kind", "code": "enum", "message": "ai.explain, ai.chat or ai.compare"}])
        items, total = svc.list_analyses(investigation_id=req.arg("investigation_id"), kind=kind, limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    router.post("/analysis/estimate", estimate, name="ai.analysis.estimate", schema=schemas.ESTIMATE)
    router.post("/analysis/explain", explain, name="ai.analysis.explain", schema=schemas.EXPLAIN)
    router.post("/analysis/compare-models", compare, name="ai.analysis.compare", schema=schemas.COMPARE)
    router.get("/analysis", analysis_list, name="ai.analysis.list")
    router.get("/analysis/:id", analysis_get, name="ai.analysis.get")

    # -- chat

    def chat_post(req):
        inv_id = req.params["id"]
        ctx.investigations.get(inv_id, with_snapshot=False)
        b = req.body
        p, model = svc.provider_for_use(b["provider_id"], b.get("model"))
        mode, budget = b.get("mode") or "quick", est.normalize_budget(b.get("budget"))
        svc.check_reachable(p)
        history_ids = svc.current_history_ids(inv_id)
        plan = svc.plan("chat", inv_id, p, model, mode, budget, message=b["message"], history_ids=history_ids)
        if plan.budget_error:
            raise budget_error(plan.budget_error)
        approval_id = None
        if p["locality"] == "cloud":
            params = svc.canonical_params("chat", p["id"], model, mode, budget, b["message"])
            svc.consume_cloud_approval(b.get("approval_id"), inv_id, params, request_id=req.request_id)
            approval_id = b["approval_id"]
        estimate_ = svc.estimate(plan)
        mid = svc.add_user_message(inv_id, b["message"], p["id"], model)
        try:
            job, _ = ctx.jobs.submit("ai.chat", {"investigation_id": inv_id, "provider_id": p["id"], "model": model, "mode": mode,
                                                 "budget": budget, "message": b["message"], "message_id": mid,
                                                 "history_ids": history_ids, "approval_id": approval_id},
                                     investigation_id=inv_id, timeout_s=svc.job_timeout(p), actor="user", request_id=req.request_id)
        except ApiError as e:
            svc.fail_message(mid, {"code": e.code, "message": e.message})
            raise
        svc.set_message_job(mid, job["id"])
        return Response(202, {"job": job, "estimate": estimate_, "message_id": mid})

    def chat_get(req):
        limit, offset = page_params(req)
        items, total = svc.chat_messages(req.params["id"], limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    router.post("/investigations/:id/chat", chat_post, name="ai.chat.post", schema=schemas.CHAT)
    router.get("/investigations/:id/chat", chat_get, name="ai.chat.list")

    # -- usage

    def usage(req):
        since = req.arg("since")
        if since is not None and (len(since) > 40 or not since[:4].isdigit()):
            raise ValidationFailed("since must be an ISO-8601 UTC timestamp",
                                   [{"path": "$.since", "code": "format", "message": "e.g. 2026-11-01T00:00:00.000Z"}])
        return svc.usage(since)

    router.get("/usage", usage, name="ai.usage")
