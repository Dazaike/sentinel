"""/api/v1 routes for the autonomous agent. Cancelling a run uses the generic POST /jobs/:id/cancel."""
from sentinel.foundation.http import Response, page_params, paged

from .service import RUN_SCHEMA


def register(router, ctx):
    svc = lambda: ctx.services["agent"]

    def run_start(req):
        job, rid = svc().start(req.body, request_id=req.request_id)
        return Response(202, {"job": job, "run_id": rid})

    def run_get(req):
        return svc().get(req.params["id"])

    def run_list(req):
        limit, offset = page_params(req)
        items, total = svc().list(investigation_id=req.arg("investigation_id"), limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    router.post("/agent/runs", run_start, name="agent.runs.start", schema=RUN_SCHEMA, max_body=16 * 1024)
    router.get("/agent/runs", run_list, name="agent.runs.list")
    router.get("/agent/runs/:id", run_get, name="agent.runs.get")
