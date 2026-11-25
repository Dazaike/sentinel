"""/api/v1 routes for intelligence (LEDGER §8 Intel block)."""
from sentinel.foundation.errors import ValidationFailed
from sentinel.foundation.http import Response, page_params, paged

from .indicators import TYPES
from .service import CONFIG_SCHEMA, RESEARCH_SCHEMA


def register(router, ctx):
    svc = lambda: ctx.services["intel"]

    def providers_list(req):
        items = svc().providers()
        return paged(items, len(items), 0, len(items))

    def provider_config(req):
        return svc().configure(req.params["id"], req.body, request_id=req.request_id)

    def research_start(req):
        job, estimate, rid = svc().start(req.body, request_id=req.request_id)
        return Response(202, {"job": job, "estimate": estimate, "research_id": rid})

    def research_get(req):
        return svc().get_research(req.params["id"])

    def research_list(req):
        limit, offset = page_params(req)
        items, total = svc().list_research(investigation_id=req.arg("investigation_id"), limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    def source_get(req):
        return svc().get_source(req.params["id"])

    def cache_list(req):
        limit, offset = page_params(req)
        t = req.arg("type")
        if t is not None and t not in TYPES:
            raise ValidationFailed("invalid type filter", [{"path": "$.query.type", "code": "enum", "message": "unknown indicator type"}])
        items, total = svc().list_cache(provider=req.arg("provider"), ind_type=t, value=req.arg("value"), limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    router.get("/intelligence/providers", providers_list, name="intel.providers.list")
    router.post("/intelligence/providers/:id/config", provider_config, name="intel.providers.config", schema=CONFIG_SCHEMA,
                max_body=8 * 1024)
    router.post("/analysis/research", research_start, name="intel.research.start", schema=RESEARCH_SCHEMA, max_body=128 * 1024)
    router.get("/analysis/research", research_list, name="intel.research.list")
    router.get("/analysis/research/:id", research_get, name="intel.research.get")
    router.get("/intelligence/sources/:id", source_get, name="intel.sources.get")
    router.get("/intelligence/cache", cache_list, name="intel.cache.list")
