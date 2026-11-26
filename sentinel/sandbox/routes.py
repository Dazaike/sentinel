"""/api/v1 routes of the sandbox package (ledger §8b Sandbox block, plus /sandbox/status, /sandbox/preflight/:id,
/sandbox/sessions/:id/reconcile and the approval-gated /sandbox/setup/* steps)."""
from sentinel.foundation.errors import ValidationFailed
from sentinel.foundation.http import Response, page_params, paged

from .service import MAX_DURATION_S, MIN_DURATION_S, STATES, TIMEOUT_BEHAVIORS

ID = r"^[a-z_]{1,40}$"
PREFLIGHT_SCHEMA = {"type": "object", "required": ["backend_id", "artifact_id"], "additionalProperties": False,
                    "properties": {"backend_id": {"type": "string", "pattern": ID},
                                   "artifact_id": {"type": "string", "pattern": r"^art_[0-9a-f]{28}$"}}}
SESSION_SCHEMA = {"type": "object", "required": ["preflight_id", "duration_s", "network"], "additionalProperties": False,
                  "properties": {"preflight_id": {"type": "string", "pattern": r"^sbp_[0-9a-f]{28}$"},
                                 "duration_s": {"type": "integer", "minimum": MIN_DURATION_S, "maximum": MAX_DURATION_S},
                                 "network": {"type": "string", "enum": ["off"]},
                                 "timeout_behavior": {"type": "string", "enum": list(TIMEOUT_BEHAVIORS)},
                                 "investigation_id": {"type": "string", "pattern": r"^inv_[0-9a-f]{28}$"}}}
APPROVAL_ID = {"type": "string", "minLength": 1, "maxLength": 64}
START_SCHEMA = {"type": "object", "additionalProperties": False, "properties": {"approval_id": APPROVAL_ID}}
CLEANUP_SCHEMA = {"type": "object", "additionalProperties": False,
                  "properties": {"approval_id": APPROVAL_ID, "preserve_events": {"type": "boolean"}}}
EMPTY_SCHEMA = {"type": "object", "additionalProperties": False, "properties": {}}  # stop/reconcile take no PID or target
SETUP_SCHEMA = {"type": "object", "additionalProperties": False,
                "properties": {"approval_id": APPROVAL_ID, "backend_id": {"type": "string", "pattern": ID}}}


def _int_arg(req, name, default, lo, hi):
    v = req.arg(name)
    if v is None:
        return default
    if not v.isdigit() or not lo <= int(v) <= hi:
        raise ValidationFailed("invalid query parameter", [{"path": f"$.query.{name}", "code": "range",
                                                           "message": f"must be {lo}-{hi}"}])
    return int(v)


def register(router, ctx):
    svc = ctx.services["sandbox"]

    def backends(req):
        return svc.backends_view()

    def status(req):
        return svc.status_view()

    def preflight(req):
        pf = svc.create_preflight(req.body["backend_id"], req.body["artifact_id"], request_id=req.request_id)
        return Response(201, {"preflight": pf})

    def get_preflight(req):
        return {"preflight": svc.get_preflight(req.params["id"])}

    def create_session(req):
        b = req.body
        s = svc.create_session(b["preflight_id"], b["duration_s"], timeout_behavior=b.get("timeout_behavior", "stop_session"),
                               investigation_id=b.get("investigation_id"), request_id=req.request_id)
        return Response(201, s)

    def list_sessions(req):
        state = req.arg("state")
        if state is not None and state not in STATES:
            raise ValidationFailed("invalid query parameter", [{"path": "$.query.state", "code": "enum",
                                                               "message": "value is not one of the allowed values"}])
        limit, offset = page_params(req)
        items, total = svc.list(state=state, limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    def get_session(req):
        return svc.get(req.params["id"])

    def start(req):
        return svc.start(req.params["id"], (req.body or {}).get("approval_id"), request_id=req.request_id)

    def stop(req):
        return svc.stop(req.params["id"], request_id=req.request_id)

    def reconcile(req):
        return svc.reconcile(req.params["id"], request_id=req.request_id)

    def cleanup(req):
        b = req.body or {}
        return svc.cleanup(req.params["id"], b.get("approval_id"), preserve_events=b.get("preserve_events", True),
                           request_id=req.request_id)

    def events(req):
        return svc.events(req.params["id"], after=_int_arg(req, "after", 0, 0, 10 ** 12),
                          limit=_int_arg(req, "limit", 200, 1, 500))

    def report(req):
        return svc.report(req.params["id"])

    router.get("/sandbox/backends", backends, name="sandbox.backends")
    router.get("/sandbox/status", status, name="sandbox.status")
    router.post("/sandbox/preflight", preflight, name="sandbox.preflight", schema=PREFLIGHT_SCHEMA, max_body=4 * 1024)
    router.get("/sandbox/preflight/:id", get_preflight, name="sandbox.preflight.get")
    router.post("/sandbox/sessions", create_session, name="sandbox.sessions.create", schema=SESSION_SCHEMA, max_body=4 * 1024)
    router.get("/sandbox/sessions", list_sessions, name="sandbox.sessions.list")
    router.get("/sandbox/sessions/:id", get_session, name="sandbox.sessions.get")
    router.post("/sandbox/sessions/:id/start", start, name="sandbox.sessions.start", schema=START_SCHEMA, max_body=1024)
    router.post("/sandbox/sessions/:id/stop", stop, name="sandbox.sessions.stop", schema=EMPTY_SCHEMA, max_body=1024)
    router.post("/sandbox/sessions/:id/reconcile", reconcile, name="sandbox.sessions.reconcile", schema=EMPTY_SCHEMA, max_body=1024)
    router.post("/sandbox/sessions/:id/cleanup", cleanup, name="sandbox.sessions.cleanup", schema=CLEANUP_SCHEMA, max_body=1024)
    router.get("/sandbox/sessions/:id/events", events, name="sandbox.sessions.events")

    def setup_start_services(req):
        b = req.body or {}
        return svc.setup(b.get("backend_id", "sandboxie_plus"), "start_services", b.get("approval_id"), request_id=req.request_id)

    def setup_prepare_box(req):
        b = req.body or {}
        return svc.setup(b.get("backend_id", "sandboxie_plus"), "prepare_box", b.get("approval_id"), request_id=req.request_id)

    router.post("/sandbox/setup/start-services", setup_start_services, name="sandbox.setup.start_services", schema=SETUP_SCHEMA,
                max_body=1024)
    router.post("/sandbox/setup/prepare-box", setup_prepare_box, name="sandbox.setup.prepare_box", schema=SETUP_SCHEMA, max_body=1024)
    router.get("/sandbox/sessions/:id/report", report, name="sandbox.sessions.report")
