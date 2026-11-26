"""Sentinel v1 deep analysis (Agent 6): Ghidra headless decompilation, function metadata and search, manual reference
builds and artifact-vs-reference comparison. Package contract: LEDGER §4; routes: LEDGER §8b Deep analysis.

Gates: decompiled code never leaves the machine (``deep.code_transfer`` is disabled and has no binder; the AI context
builder drops ``deep.*`` evidence), official-source reference retrieval is not implemented (``deep.reference_fetch``
disabled), and no .NET decompiler adapter exists.
"""
from sentinel.foundation.errors import FeatureUnavailable, ValidationFailed
from sentinel.foundation.http import Response, accepted, page_params, paged
from sentinel.foundation.jobs import JobType
from sentinel.staticanalysis.capabilities import CATEGORIES
from sentinel.staticanalysis.runner import containment_feature

from .compare import Comparer
from .decompile import SETTINGS, SHARE_MAX_FUNCTIONS, SHARE_MAX_PSEUDOCODE, Decompiler
from .ghidra import TOOL_ID
from .migrations import MIGRATIONS
from .references import REGISTER_SCHEMA, References

ART = {"type": "string", "pattern": "^art_[A-Za-z0-9]{1,64}$"}
INV = {"type": ["string", "null"], "pattern": "^inv_[A-Za-z0-9]{1,64}$"}
FN = {"type": "string", "pattern": "^fn_[0-9a-f]{1,16}$"}
DECOMPILE_SCHEMA = {
    "type": "object", "required": ["artifact_id"], "additionalProperties": False,
    "properties": {"artifact_id": ART, "investigation_id": INV,
                   "max_functions": {"type": ["integer", "null"], "minimum": 1, "maximum": 200000}},
}
COMPARE_SCHEMA = {
    "type": "object", "required": ["artifact_id", "reference_id"], "additionalProperties": False,
    "properties": {"artifact_id": ART, "reference_id": {"type": "string", "pattern": "^ref_[A-Za-z0-9]{1,64}$"},
                   "investigation_id": INV},
}
SHARE_SCHEMA = {
    "type": "object", "required": ["investigation_id", "artifact_id", "function_ids"], "additionalProperties": False,
    "properties": {"investigation_id": {"type": "string", "pattern": "^inv_[A-Za-z0-9]{1,64}$"}, "artifact_id": ART,
                   "function_ids": {"type": "array", "items": FN, "minItems": 1, "maxItems": SHARE_MAX_FUNCTIONS},
                   "include_pseudocode": {"type": "array", "items": FN, "maxItems": SHARE_MAX_PSEUDOCODE},
                   "approval_id": {"type": ["string", "null"], "maxLength": 80}},
}
TOOL_CONFIG_SCHEMA = {"type": "object", "required": ["path"], "additionalProperties": False,
                      "properties": {"path": {"type": ["string", "null"], "maxLength": 1024}}}
EMPTY = {"type": "object", "additionalProperties": False}

CODE_TRANSFER_REASON = ("Decompiled code is never sent off this machine in this release; the AI context excludes deep.* "
                        "evidence.")
FETCH_REASON = ("Official-source retrieval is not implemented; register a build you obtained yourself with "
                "POST /references/register.")


def init(ctx):
    for key, (schema, default, description) in SETTINGS.items():
        ctx.settings.register(key, schema=schema, default=default, description=description, owner="deep")
    ctx.policy.set_enabled("deep.code_transfer", False, CODE_TRANSFER_REASON)
    ctx.policy.set_enabled("deep.reference_fetch", False, FETCH_REASON)
    dec = Decompiler(ctx)
    refs = References(ctx)
    ctx.services["deep"] = {"decompiler": dec, "references": refs, "comparer": Comparer(ctx, dec, refs), "tool": dec.tool}

    def tool_test(job):
        job.stage("verify")
        dec.tool.verify()  # re-hash pins and re-read application.properties; nothing is executed
        return {"tool": dec.tool.item()}

    def estimate(params):
        return {"seconds": None, "cost": 0, "basis": "Ghidra's analysis time depends on the file's size and complexity; it "
                                                     "is not predicted. The run is capped by deep.ghidra_timeout_s."}

    ctx.jobs.register(JobType("deep.decompile", run=dec.run_job, pool="heavy", timeout_s=14400 + 300,
                              params_schema=DECOMPILE_SCHEMA, estimate=estimate,
                              description="Ghidra headless decompilation of a registered PE artifact (local, no execution)"))
    ctx.jobs.register(JobType("deep.compare", run=ctx.services["deep"]["comparer"].run_job, pool="heavy", timeout_s=900,
                              params_schema=COMPARE_SCHEMA,
                              description="Compare an artifact with a registered reference build"))
    ctx.jobs.register(JobType("deep.tool_test", run=tool_test, pool="light", timeout_s=120,
                              params_schema={"type": "object", "additionalProperties": False},
                              description="Verify the configured Ghidra installation (hashes and version file)"))


def _text_arg(req, name, max_len=200):
    v = req.arg(name)
    if v is None or v == "":
        return None
    if len(v) > max_len:
        raise ValidationFailed("invalid query parameter", [{"path": f"$.query.{name}", "code": "max_length",
                                                             "message": f"must be at most {max_len} characters"}])
    return v


def register(router, ctx):
    svc = ctx.services["deep"]
    dec, refs, cmp_ = svc["decompiler"], svc["references"], svc["comparer"]

    def list_tools(req):
        items = dec.tool.list()
        return paged(items, len(items), 0, len(items))

    def config_tool(req):
        return dec.tool.configure(req.params["id"], req.body["path"], request_id=req.request_id)

    def test_tool(req):
        if not dec.tool.item(req.params["id"])["configured"]:
            raise FeatureUnavailable("tool ghidra", "not configured")
        job, est = ctx.jobs.submit("deep.tool_test", {}, request_id=req.request_id)
        return accepted(job, est)

    def decompile(req):
        b = req.body
        art = ctx.artifacts.get(b["artifact_id"])
        iid = b.get("investigation_id")
        if iid:
            ctx.investigations.get(iid, with_snapshot=False)
        dec.check_submit(art)
        params = {"artifact_id": art["id"]}
        if iid:
            params["investigation_id"] = iid
        if b.get("max_functions"):
            params["max_functions"] = b["max_functions"]
        job, est = ctx.jobs.submit("deep.decompile", params, investigation_id=iid,
                                   timeout_s=ctx.settings.get("deep.ghidra_timeout_s") + 300, request_id=req.request_id)
        return accepted(job, est)

    def get_decompilation(req):
        return dec.get(req.params["id"])

    def list_functions(req):
        limit, offset = page_params(req)
        cap = req.arg("capability")
        if cap and cap not in CATEGORIES:
            raise ValidationFailed("invalid query parameter", [{"path": "$.query.capability", "code": "enum",
                                                                 "message": f"must be one of {', '.join(CATEGORIES)}"}])
        items, total, d = dec.functions(req.params["id"], limit=limit, offset=offset, q=_text_arg(req, "q"),
                                        capability=cap or None)
        return {**paged(items, limit, offset, total), "decompilation_id": d["id"], "status": d["status"],
                "tool": {"id": d["tool"], "version": d["tool_version"]}, "truncated": bool(d["truncated"]),
                **dec.artifact_identity(d)}

    def get_function(req):
        return dec.function(req.params["id"], req.params["function_id"])

    def share(req):
        out = dec.share(req.body, request_id=req.request_id)
        return {"evidence": out["evidence"], "pseudocode_included": out["pseudocode_included"]}

    def register_ref(req):
        return Response(201, refs.register(req.body, request_id=req.request_id))

    def list_refs(req):
        limit, offset = page_params(req)
        items, total = refs.list(limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    def compare(req):
        b = req.body
        art = ctx.artifacts.get(b["artifact_id"])
        ref = refs.row(b["reference_id"])
        iid = b.get("investigation_id")
        if iid:
            ctx.investigations.get(iid, with_snapshot=False)
        cmp_.check_submit(art, ref)
        params = {"artifact_id": art["id"], "reference_id": ref["id"]}
        if iid:
            params["investigation_id"] = iid
        job, est = ctx.jobs.submit("deep.compare", params, investigation_id=iid, request_id=req.request_id)
        return accepted(job, est)

    def list_comparisons(req):
        limit, offset = page_params(req)
        items, total = cmp_.list(artifact_id=_text_arg(req, "artifact_id", 80), reference_id=_text_arg(req, "reference_id", 80),
                                 limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    router.get("/deep/tools", list_tools, name="deep.tools.list")
    router.get("/deep/tools/:id", lambda req: dec.tool.item(req.params["id"]), name="deep.tools.get")
    router.post("/deep/tools/:id/config", config_tool, name="deep.tools.config", schema=TOOL_CONFIG_SCHEMA)
    router.post("/deep/tools/:id/test", test_tool, name="deep.tools.test", schema=EMPTY)
    router.post("/analysis/decompile", decompile, name="deep.decompile", schema=DECOMPILE_SCHEMA)
    router.get("/decompilations/:id", get_decompilation, name="deep.decompilations.get")
    router.get("/artifacts/:id/functions", list_functions, name="deep.functions.list")
    router.get("/artifacts/:id/functions/:function_id", get_function, name="deep.functions.get")
    router.post("/deep/functions/share", share, name="deep.functions.share", schema=SHARE_SCHEMA)
    router.post("/references/register", register_ref, name="deep.references.register", schema=REGISTER_SCHEMA)
    router.get("/references", list_refs, name="deep.references.list")
    router.get("/references/:id", lambda req: refs.get(req.params["id"]), name="deep.references.get")
    router.post("/analysis/compare", compare, name="deep.compare", schema=COMPARE_SCHEMA)
    router.get("/comparisons", list_comparisons, name="deep.comparisons.list")
    router.get("/comparisons/:id", lambda req: cmp_.get(req.params["id"]), name="deep.comparisons.get")


def features(ctx):
    svc = ctx.services.get("deep")
    if not svc:
        return {}
    item = svc["tool"].item()
    static = "staticanalysis" in ctx.services
    ghidra = {"available": item["available"], "enabled": item["available"],
              "reason": f"Ghidra {item['version']} configured and pinned" if item["available"] else item["reason"]}
    try:
        ctx.policy.ensure_enabled("deep.decompile")
        action_ok, action_reason = True, ""
    except FeatureUnavailable as e:
        action_ok, action_reason = False, e.details.get("reason") or "action deep.decompile is disabled"
    dec_ok = item["available"] and static and action_ok
    dec_reason = ("Ghidra headless decompilation of PE files in a job object" if dec_ok else
                  (action_reason or ("the static analysis package is not loaded" if not static else ghidra["reason"])))
    contain = containment_feature()
    return {
        f"deep.tool.{TOOL_ID}": ghidra,
        "deep.decompile": {"available": dec_ok, "enabled": dec_ok, "reason": dec_reason},
        "deep.tool_containment": contain,
        "deep.references": {"available": True, "enabled": True,
                            "reason": "manual registration of user-supplied builds (SHA-256 verified, signature observed)"},
        "deep.reference_fetch": {"available": False, "enabled": False, "reason": FETCH_REASON},
        "deep.comparison": {"available": static, "enabled": static,
                            "reason": "compares stored static results of both files" if static else
                            "the static analysis package is not loaded"},
        "deep.function_similarity": {"available": dec_ok, "enabled": dec_ok,
                                     "reason": "requires decompilations of both files" if dec_ok else dec_reason},
        "deep.dotnet": {"available": False, "enabled": False,
                        "reason": "no .NET decompiler adapter in this release; managed code is not decompiled"},
        "deep.code_transfer": {"available": False, "enabled": False, "reason": CODE_TRANSFER_REASON},
    }


__all__ = ["MIGRATIONS", "init", "register", "features"]
