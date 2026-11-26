"""Foundation /api/v1 routes."""
import os
import re

from .errors import ApiError
from .http import Response, SSEResponse, accepted, page_params, paged  # noqa: F401 - accepted re-exported for packages
from .investigations import CREATE_SCHEMA, STATUSES, UPDATE_SCHEMA
from .jobs import STATES, TERMINAL
from .util import SCHEMA_VERSION

ARTIFACT_SCHEMA = {"type": "object", "required": ["path"], "properties": {"path": {"type": "string", "minLength": 1, "maxLength": 1024}},
                   "additionalProperties": False}
APPROVAL_SCHEMA = {
    "type": "object", "required": ["action", "target", "confirm"],
    "properties": {"action": {"type": "string", "pattern": r"^[a-z]+\.[a-z_]+$", "maxLength": 64},
                   "target": {"type": "object"}, "params": {"type": "object"}, "confirm": {"const": True}},
    "additionalProperties": False,
}
SETTINGS_SCHEMA = {"type": "object", "required": ["key", "value"],
                   "properties": {"key": {"type": "string", "maxLength": 128}, "value": {},
                                  "expected_revision": {"type": "integer", "minimum": 0}},
                   "additionalProperties": False}
EMPTY_SCHEMA = {"type": "object", "additionalProperties": False}


def _enum_arg(req, name, allowed):
    v = req.arg(name)
    if v is not None and v not in allowed:
        raise ApiError("validation_failed", f"invalid {name}",
                       details={"errors": [{"path": f"$.query.{name}", "code": "enum", "message": "not an allowed value"}]})
    return v


def _int_arg(req, name, default=0):
    v = req.arg(name)
    if v is None or v == "":
        return default
    if not re.fullmatch(r"\d{1,12}", v):
        raise ApiError("validation_failed", f"invalid {name}",
                       details={"errors": [{"path": f"$.query.{name}", "code": "type", "message": "expected a non-negative integer"}]})
    return int(v)


def register(router, ctx):
    r = router

    # -- system
    def health(req):
        return {"schema_version": SCHEMA_VERSION, "status": "ok", "started_at": ctx.started_at,
                "db": {"schema_version": ctx.db.schema_version()}, "jobs": ctx.jobs.stats(),
                "legacy": {"attached": not getattr(ctx.legacy, "reason", None)}, "packages": ctx.packages}

    def features(req):
        return {"schema_version": SCHEMA_VERSION, "features": ctx.features.snapshot(), "actions": ctx.policy.list()}

    r.get("/health", health, name="health")
    r.get("/features", features, name="features")

    # -- settings
    def settings_list(req):
        return {"revision": ctx.settings.revision(), "items": ctx.settings.all()}

    def settings_set(req):
        b = req.body
        rev = ctx.settings.set(b["key"], b["value"], expected_revision=b.get("expected_revision"), request_id=req.request_id)
        return {"revision": rev, "item": next(i for i in ctx.settings.all() if i["key"] == b["key"])}

    r.get("/settings", settings_list, name="settings.list")
    r.post("/settings", settings_set, name="settings.set", schema=SETTINGS_SCHEMA)

    # -- investigations
    def inv_list(req):
        limit, offset = page_params(req)
        items, total = ctx.investigations.list(status=_enum_arg(req, "status", STATUSES),
                                               target_type=_enum_arg(req, "target_type", ("process", "connection", "finding", "artifact", "search", "folder")),
                                               limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    def inv_create(req):
        inv = ctx.investigations.create(req.body["target"], notes=req.body.get("notes", ""), request_id=req.request_id)
        return Response(201, inv)

    def inv_get(req):
        return ctx.investigations.get(req.params["id"])

    def inv_update(req):
        b = req.body
        return ctx.investigations.update(req.params["id"], status=b.get("status"), notes=b.get("notes"),
                                         expected_revision=b.get("expected_revision"), request_id=req.request_id)

    def inv_evidence(req):
        ctx.investigations.get(req.params["id"], with_snapshot=False)
        limit, offset = page_params(req)
        items, total = ctx.evidence.list(investigation_id=req.params["id"], kind=req.arg("kind"), limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    r.get("/investigations", inv_list, name="investigations.list")
    r.post("/investigations", inv_create, name="investigations.create", schema=CREATE_SCHEMA)
    r.get("/investigations/:id", inv_get, name="investigations.get")
    r.post("/investigations/:id", inv_update, name="investigations.update", schema=UPDATE_SCHEMA)
    r.get("/investigations/:id/evidence", inv_evidence, name="investigations.evidence")

    # -- jobs
    def job_list(req):
        limit, offset = page_params(req)
        items, total = ctx.jobs.list(state=_enum_arg(req, "state", STATES), type=req.arg("type"),
                                     investigation_id=req.arg("investigation_id"), limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    def job_get(req):
        return ctx.jobs.get(req.params["id"])

    def job_events(req):
        jid = req.params["id"]
        job = ctx.jobs.get(jid, include_result=False)
        last = req.headers.get("Last-Event-ID")
        after = _int_arg(req, "after", 0)
        if last is not None and re.fullmatch(r"\d{1,12}", last.strip()):
            after = max(after, int(last.strip()))
        if req.wants_sse():
            return SSEResponse(lambda stream: _job_stream(ctx, jid, after, stream))
        limit, _ = page_params(req, default=200, max_limit=500)
        evs = ctx.jobs.events(jid, after=after, limit=limit)
        return {"items": evs, "page": {"limit": limit, "offset": 0, "total": None}, "after": after,
                "next_after": evs[-1]["seq"] if evs else after,
                "job": {k: job[k] for k in ("id", "state", "stage", "progress")}, "terminal": job["state"] in TERMINAL}

    def job_cancel(req):
        return ctx.jobs.cancel(req.params["id"], request_id=req.request_id)

    r.get("/jobs", job_list, name="jobs.list")
    r.get("/jobs/:id", job_get, name="jobs.get")
    r.get("/jobs/:id/events", job_events, name="jobs.events")
    r.post("/jobs/:id/cancel", job_cancel, name="jobs.cancel", schema=EMPTY_SCHEMA)

    # -- approvals
    def apv_list(req):
        limit, offset = page_params(req)
        items, total = ctx.approvals.list(limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    def apv_create(req):
        b = req.body
        a = ctx.approvals.issue(req, action=b["action"], target=b["target"], params=b.get("params") or {})
        return Response(201, {"approval": a})

    def apv_get(req):
        return ctx.approvals.get(req.params["id"])

    r.get("/approvals", apv_list, name="approvals.list")
    r.post("/approvals", apv_create, name="approvals.create", schema=APPROVAL_SCHEMA)
    r.get("/approvals/:id", apv_get, name="approvals.get")

    # -- audit
    def audit_list(req):
        limit, offset = page_params(req)
        items, total = ctx.audit.list(category=req.arg("category"), action=req.arg("action"), limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    r.get("/audit", audit_list, name="audit.list")

    # -- artifacts
    def art_register(req):
        return Response(201, ctx.artifacts.register(req.body["path"], request_id=req.request_id))

    def art_list(req):
        limit, offset = page_params(req)
        sha = req.arg("sha256")
        if sha is not None and not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ApiError("validation_failed", "invalid sha256",
                           details={"errors": [{"path": "$.query.sha256", "code": "pattern", "message": "64 lowercase hex"}]})
        items, total = ctx.artifacts.list(sha256=sha, limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    def art_get(req):
        return ctx.artifacts.get(req.params["id"])

    def art_revalidate(req):
        return ctx.artifacts.revalidate(req.params["id"])

    UPLOAD_MAX = 256 * 1024 * 1024

    def art_upload(req):
        """Drag-and-drop / file-picker intake: the browser cannot reveal a file's real path, so the bytes are streamed
        to ``<data_dir>/uploads`` and registered like any other artifact. Body: raw bytes (application/octet-stream);
        ``?name=`` is the display name."""
        art = ctx.artifacts.ingest_upload(os.path.join(ctx.config.data_dir, "uploads"), req.arg("name") or "sample.bin",
                                          req.stream_body, request_id=req.request_id)
        return Response(201, art)

    r.post("/artifacts/upload", art_upload, name="artifacts.upload", max_body=UPLOAD_MAX, raw=True)
    r.post("/artifacts", art_register, name="artifacts.register", schema=ARTIFACT_SCHEMA)
    r.get("/artifacts", art_list, name="artifacts.list")
    r.get("/artifacts/:id", art_get, name="artifacts.get")
    r.post("/artifacts/:id/revalidate", art_revalidate, name="artifacts.revalidate", schema=EMPTY_SCHEMA)


def _job_stream(ctx, jid, after, stream):
    """SSE: replay events after ``after`` then follow live; heartbeat comments; ``end`` event when terminal."""
    stream.retry(3000)
    while not stream.expired:
        evs = ctx.jobs.wait_events(jid, after=after, timeout=stream.heartbeat_s)
        for ev in evs:
            stream.send(ev, event=ev["type"], id=ev["seq"])
            after = ev["seq"]
        job = ctx.jobs.get(jid, include_result=False)
        if job["state"] in TERMINAL and not ctx.jobs.events(jid, after=after, limit=1):
            stream.send({"state": job["state"], "after": after}, event="end", id=after)
            return
        if not evs and stream.heartbeat_due():
            stream.heartbeat()
    stream.send({"reason": "max_lifetime", "after": after}, event="reconnect", id=after)
