"""/api/v1 routes for the MCP gate (all token-protected like every v1 route; docs/api/mcp.md)."""
from sentinel.foundation.http import Response, accepted, page_params, paged

_NS = ["string", "null"]
CLIENT = {"type": "object", "required": ["name", "transport"], "additionalProperties": False,
          "properties": {"name": {"type": "string", "minLength": 1, "maxLength": 120},
                         "version": {"type": _NS, "maxLength": 80},
                         "transport": {"type": "string", "enum": ["stdio", "http"]},
                         "session_id": {"type": _NS, "maxLength": 200},
                         "run_id": {"type": _NS, "pattern": r"^agr_[0-9a-f]{28}\Z"}}}
EMPTY = {"type": "object", "additionalProperties": False}
AUTHORIZE = {"type": "object", "required": ["tool", "client"], "additionalProperties": False,
             "properties": {"tool": {"type": "string", "minLength": 1, "maxLength": 80}, "args": {"type": "object"}, "client": CLIENT}}
COMPLETE = {"type": "object", "required": ["status"], "additionalProperties": False,
            "properties": {"status": {"type": "string", "enum": ["ok", "error", "cancelled", "timeout", "approval_required"]},
                           "summary": {"type": _NS, "maxLength": 2000},
                           "result_preview": {"type": _NS, "maxLength": 200000},
                           "error_code": {"type": _NS, "maxLength": 80},
                           "duration_ms": {"type": ["integer", "null"], "minimum": 0}}}
EVENT = {"type": "object", "required": ["level", "source", "message"], "additionalProperties": False,
         "properties": {"level": {"type": "string", "enum": ["info", "warn", "error"]},
                        "source": {"type": "string", "minLength": 1, "maxLength": 80},
                        "message": {"type": "string", "minLength": 1, "maxLength": 4000}}}
HEARTBEAT = {"type": "object", "required": ["transport"],
             "properties": {"transport": {"type": "string", "enum": ["stdio", "http"]}, "pid": {"type": ["integer", "null"]},
                            "port": {"type": ["integer", "null"]}, "version": {"type": _NS, "maxLength": 80},
                            "started_at": {"type": _NS, "maxLength": 40},
                            "client": {"type": ["object", "null"], "required": ["name"],
                                       "properties": {"name": {"type": "string", "minLength": 1, "maxLength": 120},
                                                      "version": {"type": _NS, "maxLength": 80},
                                                      "session_id": {"type": _NS, "maxLength": 200}}}}}
PENDING_CREATE = {"type": "object", "required": ["tool", "client_name"], "additionalProperties": False,
                  "properties": {"tool": {"type": "string", "minLength": 1, "maxLength": 80}, "args": {"type": "object"},
                                 "approval_request": {"type": ["object", "null"]},
                                 "client_name": {"type": "string", "minLength": 1, "maxLength": 120}}}
DECIDE = {"type": "object", "required": ["decision"], "additionalProperties": False,
          "properties": {"decision": {"type": "string", "enum": ["approve", "deny"]},
                         "approval_id": {"type": _NS, "pattern": r"^apv_[0-9a-f]{28}\Z"}}}
CONSUME = {"type": "object", "required": ["args_digest"], "additionalProperties": False,
           "properties": {"args_digest": {"type": "string", "pattern": r"^[0-9a-f]{64}\Z"}}}
TEST = {"type": "object", "additionalProperties": False,
        "properties": {"tool": {"type": "string", "minLength": 1, "maxLength": 80}, "args": {"type": "object"}}}


def register(router, ctx):
    gate = lambda: ctx.services["mcpgate"]

    def status(req):
        return gate().status()

    def tools(req):
        return gate().tools()

    def policy(req):
        return gate().policy(req.arg("client") or "mcp-client")

    def connection(req):
        return gate().connection()

    def rotate(req):
        return gate().rotate_token(request_id=req.request_id)

    def authorize(req):
        return gate().authorize(req.body, request_id=req.request_id)

    def complete(req):
        return gate().complete(req.params["id"], req.body, request_id=req.request_id)

    def calls(req):
        limit, offset = page_params(req)
        items, total = gate().list_calls(tool=req.arg("tool"), status=req.arg("status"), client=req.arg("client"),
                                         limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    def events(req):
        limit, offset = page_params(req)
        items, total = gate().list_events(level=req.arg("level"), limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    def event_add(req):
        gate().event(req.body["level"], req.body["source"], req.body["message"])
        return Response(201, {"ok": True})

    def heartbeat(req):
        return gate().heartbeat(req.body)

    def pending_create(req):
        return Response(201, gate().create_pending(req.body, request_id=req.request_id))

    def pending_list(req):
        limit, offset = page_params(req)
        items, total = gate().list_pending(status=req.arg("status"), limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    def pending_get(req):
        return gate().get_pending(req.params["id"])

    def pending_decide(req):
        return gate().decide(req.params["id"], req.body["decision"], req.body.get("approval_id"), request_id=req.request_id)

    def pending_consume(req):
        return gate().consume(req.params["id"], req.body["args_digest"], request_id=req.request_id)

    def test(req):
        body = req.body
        job, estimate = ctx.jobs.submit("mcp.test", {"tool": body.get("tool") or "get_system_status", "args": body.get("args") or {}},
                                        request_id=req.request_id)
        return accepted(job, estimate)

    router.get("/mcp/status", status, name="mcp.status")
    router.get("/mcp/tools", tools, name="mcp.tools")
    router.get("/mcp/policy", policy, name="mcp.policy")
    router.get("/mcp/connection", connection, name="mcp.connection")
    router.post("/mcp/http-token/rotate", rotate, name="mcp.token.rotate", schema=EMPTY)
    router.post("/mcp/authorize", authorize, name="mcp.authorize", schema=AUTHORIZE, max_body=128 * 1024)
    router.post("/mcp/calls/:id/complete", complete, name="mcp.calls.complete", schema=COMPLETE, max_body=256 * 1024)
    router.get("/mcp/calls", calls, name="mcp.calls.list")
    router.get("/mcp/events", events, name="mcp.events.list")
    router.post("/mcp/events", event_add, name="mcp.events.add", schema=EVENT)
    router.post("/mcp/heartbeat", heartbeat, name="mcp.heartbeat", schema=HEARTBEAT)
    router.post("/mcp/pending", pending_create, name="mcp.pending.create", schema=PENDING_CREATE, max_body=128 * 1024)
    router.get("/mcp/pending", pending_list, name="mcp.pending.list")
    router.get("/mcp/pending/:id", pending_get, name="mcp.pending.get")
    router.post("/mcp/pending/:id/decide", pending_decide, name="mcp.pending.decide", schema=DECIDE)
    router.post("/mcp/pending/:id/consume", pending_consume, name="mcp.pending.consume", schema=CONSUME)
    router.post("/mcp/test", test, name="mcp.test", schema=TEST)
