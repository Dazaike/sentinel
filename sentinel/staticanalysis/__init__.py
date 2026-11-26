"""Sentinel v1 static analysis (Agent 4): non-executing PE analysis, strings, capabilities, Authenticode observation
and optional local tools (capa, FLOSS, Detect It Easy, YARA). Package contract: LEDGER §4; routes: LEDGER §8 Static.
"""
from sentinel.foundation.errors import ApiError, ArtifactChanged, FeatureUnavailable, NotFound, ValidationFailed
from sentinel.foundation.http import accepted, page_params, paged
from sentinel.foundation.jobs import JobType

from .capabilities import BASES, CATEGORIES
from .classify import KINDS
from .migrations import MIGRATIONS
from .runner import containment_feature
from .service import ENCODINGS, LEVELS, SETTINGS, StaticService
from .tools import SPECS

ANALYZE_SCHEMA = {
    "type": "object", "required": ["artifact_id"], "additionalProperties": False,
    "properties": {"artifact_id": {"type": "string", "pattern": "^art_[A-Za-z0-9]{1,64}$"},
                   "level": {"enum": list(LEVELS)},
                   "investigation_id": {"type": ["string", "null"], "pattern": "^inv_[A-Za-z0-9]{1,64}$"}},
}
JOB_SCHEMA = {**ANALYZE_SCHEMA, "required": ["artifact_id", "level"]}
TOOL_CONFIG_SCHEMA = {
    "type": "object", "required": ["path"], "additionalProperties": False,
    "properties": {"path": {"type": ["string", "null"], "maxLength": 1024},
                   "rules_dir": {"type": ["string", "null"], "maxLength": 1024}},
}
TOOL_JOB_SCHEMA = {"type": "object", "required": ["tool_id"], "additionalProperties": False,
                   "properties": {"tool_id": {"enum": list(SPECS)}}}


def init(ctx):
    for key, (schema, default, description) in SETTINGS.items():
        ctx.settings.register(key, schema=schema, default=default, description=description, owner="staticanalysis")
    svc = StaticService(ctx)
    ctx.services["staticanalysis"] = svc

    def estimate(params):
        try:
            art = ctx.artifacts.get(params["artifact_id"])
        except NotFound:
            return None
        tools = [t["id"] for t in svc.tools.list() if t["available"]] if params.get("level") == "advanced" else []
        return {"seconds": None, "bytes": art["size"], "level": params.get("level"), "tools": tools, "cost": 0,
                "basis": "Duration depends on file size and the configured tools; it is not predicted."}

    def tool_test(job):
        tool_id = job.params["tool_id"]
        job.stage("version")
        item = svc.tools.probe(tool_id, cancel_check=job.check)
        if item["status"] != "ok":
            raise FeatureUnavailable(f"tool {tool_id}", item["reason"] or item["status"])
        return {"tool": item}

    ctx.jobs.register(JobType("static.analyze", run=svc.run_job, pool="heavy", timeout_s=1800, params_schema=JOB_SCHEMA,
                              estimate=estimate, description="Non-executing static analysis of a registered artifact"))
    ctx.jobs.register(JobType("static.tool_test", run=tool_test, pool="light", timeout_s=120, params_schema=TOOL_JOB_SCHEMA,
                              description="Verify a configured analysis tool and record its version"))


def _enum_arg(req, name, allowed):
    v = req.arg(name)
    if v is None or v == "":
        return None
    if v not in allowed:
        raise ValidationFailed("invalid query parameter", [{"path": f"$.query.{name}", "code": "enum",
                                                             "message": f"must be one of {', '.join(allowed)}"}])
    return v


def _text_arg(req, name, max_len=200):
    v = req.arg(name)
    if v is None or v == "":
        return None
    if len(v) > max_len:
        raise ValidationFailed("invalid query parameter", [{"path": f"$.query.{name}", "code": "max_length",
                                                             "message": f"must be at most {max_len} characters"}])
    return v


def register(router, ctx):
    svc = ctx.services["staticanalysis"]

    def analyze(req):
        b = req.body
        art = ctx.artifacts.get(b["artifact_id"])
        if art["status"] != "valid":
            raise ArtifactChanged(art["id"], art["status"])
        iid = b.get("investigation_id")
        if iid:
            ctx.investigations.get(iid, with_snapshot=False)
        max_bytes = ctx.settings.get("static.max_file_bytes")
        if art["size"] > max_bytes:
            raise ApiError("payload_too_large", "artifact is larger than the static analysis limit",
                           details={"size": art["size"], "max_bytes": max_bytes})
        level = b.get("level") or "basic"
        timeout = ctx.settings.get("static.worker_timeout_s") + 300
        if level == "advanced":
            timeout += (len(SPECS) + 1) * ctx.settings.get("static.tool_timeout_s")
        params = {"artifact_id": art["id"], "level": level}
        if iid:
            params["investigation_id"] = iid
        job, est = ctx.jobs.submit("static.analyze", params, investigation_id=iid, timeout_s=timeout, request_id=req.request_id)
        return accepted(job, est)

    def get_static(req):
        return svc.latest(req.params["id"])

    def get_strings(req):
        limit, offset = page_params(req)
        items, total, run = svc.strings(req.params["id"], limit=limit, offset=offset, q=_text_arg(req, "q"),
                                        kind=_enum_arg(req, "kind", KINDS), encoding=_enum_arg(req, "encoding", ENCODINGS))
        return {**paged(items, limit, offset, total), "static_id": run["id"], "result_id": run["result_id"],
                **svc.page_identity(run)}

    def get_imports(req):
        limit, offset = page_params(req)
        items, total, run = svc.imports(req.params["id"], limit=limit, offset=offset, q=_text_arg(req, "q"))
        return {**paged(items, limit, offset, total), "static_id": run["id"], "result_id": run["result_id"],
                **svc.page_identity(run)}

    def get_caps(req):
        limit, offset = page_params(req)
        items, total, run = svc.capabilities(req.params["id"], limit=limit, offset=offset,
                                             category=_enum_arg(req, "category", CATEGORIES),
                                             basis=_enum_arg(req, "basis", BASES))
        return {**paged(items, limit, offset, total), "static_id": run["id"], "result_id": run["result_id"],
                **svc.page_identity(run)}

    def list_tools(req):
        items = svc.tools.list()
        return paged(items, len(items), 0, len(items))

    def get_tool(req):
        return svc.tools.item(req.params["id"])

    def config_tool(req):
        return svc.tools.configure(req.params["id"], req.body["path"], req.body.get("rules_dir"), request_id=req.request_id)

    def test_tool(req):
        tool_id = req.params["id"]
        if not svc.tools.item(tool_id)["configured"]:
            raise FeatureUnavailable(f"tool {tool_id}", "not configured")
        ctx.policy.ensure_enabled("static.tool_run")
        job, est = ctx.jobs.submit("static.tool_test", {"tool_id": tool_id}, request_id=req.request_id)
        return accepted(job, est)

    router.post("/analysis/static", analyze, name="static.analyze", schema=ANALYZE_SCHEMA)
    router.get("/artifacts/:id/static", get_static, name="static.result")
    router.get("/artifacts/:id/strings", get_strings, name="static.strings")
    router.get("/artifacts/:id/imports", get_imports, name="static.imports")
    router.get("/artifacts/:id/capabilities", get_caps, name="static.capabilities")
    router.get("/tools", list_tools, name="static.tools.list")
    router.get("/tools/:id", get_tool, name="static.tools.get")
    router.post("/tools/:id/config", config_tool, name="static.tools.config", schema=TOOL_CONFIG_SCHEMA)
    router.post("/tools/:id/test", test_tool, name="static.tools.test", schema={"type": "object", "additionalProperties": False})


def features(ctx):
    svc = ctx.services.get("staticanalysis")
    flags = {"staticanalysis.worker_containment": containment_feature()}
    if svc:
        flags.update(svc.features())
    return flags


__all__ = ["MIGRATIONS", "init", "register", "features"]
