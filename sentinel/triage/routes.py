"""Triage /api/v1 routes (docs/api/triage.md)."""
import re

from sentinel.foundation.errors import ValidationFailed
from sentinel.foundation.http import Response, page_params, paged
from sentinel.foundation.investigations import FOLDER_DEFAULT_FILES, FOLDER_MAX_FILES, SEARCH_MAX_SCOPES
from sentinel.foundation.util import SCHEMA_VERSION

from .search import SOURCE_LABEL, SOURCES
from .terms import MAX_TERMS, WEIGHTS, extract

SEARCH_SCHEMA = {
    "type": "object", "required": ["query"], "additionalProperties": False,
    "properties": {"query": {"type": "string", "minLength": 1, "maxLength": 500},
                   "scopes": {"type": "array", "maxItems": SEARCH_MAX_SCOPES, "items": {"type": "string", "minLength": 1, "maxLength": 1024}},
                   "notes": {"type": "string", "maxLength": 10000}},
}
FOLDER_SCHEMA = {
    "type": "object", "required": ["path"], "additionalProperties": False,
    "properties": {"path": {"type": "string", "minLength": 1, "maxLength": 1024}, "recursive": {"type": "boolean"},
                   "max_files": {"type": "integer", "minimum": 1, "maximum": FOLDER_MAX_FILES},
                   "notes": {"type": "string", "maxLength": 10000}},
}
EMPTY_SCHEMA = {"type": "object", "additionalProperties": False}
JOB_ID = re.compile(r"^job_[A-Za-z0-9]{1,64}$")


def _enum_arg(req, name, allowed):
    v = req.arg(name)
    if v is None or v == "":
        return None
    if v not in allowed:
        raise ValidationFailed("invalid query parameter", [{"path": f"$.query.{name}", "code": "enum",
                                                             "message": f"must be one of {', '.join(allowed)}"}])
    return v


def _job_arg(req):
    v = req.arg("job_id")
    if v is None or v == "":
        return None
    if not JOB_ID.match(v):
        raise ValidationFailed("invalid query parameter", [{"path": "$.query.job_id", "code": "pattern", "message": "not a job id"}])
    return v


def register(router, ctx):
    svc = ctx.services["triage"]

    def start(req, target):
        notes = req.body.get("notes", "")
        inv = ctx.investigations.create(target, notes=notes, request_id=req.request_id)
        job, est = svc.submit(inv, request_id=req.request_id)
        return Response(202, {"investigation": inv, "job": job, "estimate": est})

    def search(req):
        b = req.body
        target = {"type": "search", "query": b["query"], **({"scopes": b["scopes"]} if b.get("scopes") else {})}
        return start(req, target)

    def folder(req):
        b = req.body
        target = {"type": "folder", "path": b["path"], "recursive": b.get("recursive", True),
                  "max_files": b.get("max_files", FOLDER_DEFAULT_FILES)}
        return start(req, target)

    def rerun(req):
        inv = ctx.investigations.get(req.params["id"], with_snapshot=False)
        job, est = svc.submit(inv, request_id=req.request_id)
        return Response(202, {"job": job, "estimate": est})

    def hits(req):
        limit, offset = page_params(req, default=100, max_limit=200)
        iid = req.params["id"]
        svc.investigation(iid, "search")
        items, total, counts, job = svc.hits(iid, source=_enum_arg(req, "source", SOURCES), job_id=_job_arg(req), limit=limit, offset=offset)
        return {**paged(items, limit, offset, total), "job": job, "source_counts": counts,
                "sources": [{"id": s, "label": SOURCE_LABEL[s]} for s in SOURCES],
                "limitations": ["Hits are deterministic matches on local data, ranked by how many of your terms they match. "
                                "They are leads, not findings."]}

    def files(req):
        limit, offset = page_params(req, default=100, max_limit=200)
        iid = req.params["id"]
        svc.investigation(iid, "folder")
        items, total, by_band, job = svc.files(
            iid, sort=_enum_arg(req, "sort", tuple(svc.FILE_SORTS)) or "score", order=_enum_arg(req, "order", ("asc", "desc")),
            kind=_enum_arg(req, "kind", ("pe", "script", "archive", "elf", "other")),
            band=_enum_arg(req, "band", ("high", "medium", "low", "none")), job_id=_job_arg(req), limit=limit, offset=offset)
        return {**paged(items, limit, offset, total), "job": job, "band_counts": by_band,
                "limitations": ["Scores rank files for review; they are not a verdict. No factors does not mean clean.",
                                "Nothing in the folder was executed."]}

    def terms(req):
        q = req.arg("q") or ""
        if not q.strip() or len(q) > 500:
            raise ValidationFailed("invalid query parameter", [{"path": "$.query.q", "code": "length", "message": "1-500 characters"}])
        ex = extract(q)
        return {"schema_version": SCHEMA_VERSION, "terms": [t.as_dict() for t in ex.terms], "dropped": ex.dropped, "max_terms": MAX_TERMS,
                "weights": WEIGHTS, "limitations": ["Terms are extracted by fixed rules, not by a model; nothing is searched by this call."]}

    def locations(req):
        items = svc.locations()
        return {"items": items, "page": {"limit": len(items), "offset": 0, "total": len(items)},
                "limitations": ["Searched by file and folder name only (never contents) when a question names no folder."]}

    router.post("/investigations/search", search, name="triage.search", schema=SEARCH_SCHEMA)
    router.post("/investigations/folder", folder, name="triage.folder", schema=FOLDER_SCHEMA)
    router.post("/investigations/:id/triage/run", rerun, name="triage.run", schema=EMPTY_SCHEMA)
    router.get("/investigations/:id/triage/hits", hits, name="triage.hits")
    router.get("/investigations/:id/triage/files", files, name="triage.files")
    router.get("/triage/terms", terms, name="triage.terms")
    router.get("/triage/locations", locations, name="triage.locations")
