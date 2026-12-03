"""/api/v1 routes for the home network inventory. Cancelling a scan uses the generic POST /jobs/:id/cancel."""
from sentinel.foundation.errors import ValidationFailed
from sentinel.foundation.http import Response, page_params, paged

from .service import LOOKUP_PARAMS

EMPTY = {"type": "object", "additionalProperties": False, "properties": {}}
DEVICE_SCHEMA = {"type": "object", "additionalProperties": False,
                 "properties": {"name": {"type": ["string", "null"], "maxLength": 64},
                                "notes": {"type": "string", "maxLength": 2000}}}
LOOKUP_SCHEMA = {"type": "object", "additionalProperties": False,
                 "properties": {"approval_id": {"type": "string", "maxLength": 64}, "ouis": LOOKUP_PARAMS["properties"]["ouis"]}}


def register(router, ctx):
    svc = lambda: ctx.services["lan"]  # noqa: E731

    def scan_start(req):
        job, sid = svc().start_scan(request_id=req.request_id)
        return Response(202, {"job": job, "scan_id": sid})

    def scan_list(req):
        limit, offset = page_params(req)
        items, total = svc().list_scans(limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    def device_list(req):
        limit, offset = page_params(req)
        raw = req.arg("online")
        if raw not in (None, "true", "false"):
            raise ValidationFailed("invalid filter", [{"path": "$.query.online", "code": "enum", "message": "must be true or false"}])
        items, total = svc().list_devices(online=None if raw is None else raw == "true", limit=limit, offset=offset)
        return paged(items, limit, offset, total)

    def vendors_lookup(req):
        return Response(202, {"job": svc().start_vendor_lookup(req.body, request_id=req.request_id)})

    router.post("/lan/scans", scan_start, name="lan.scans.start", schema=EMPTY)
    router.get("/lan/scans", scan_list, name="lan.scans.list")
    router.get("/lan/scans/:id", lambda req: svc().get_scan(req.params["id"]), name="lan.scans.get")
    router.get("/lan/devices", device_list, name="lan.devices.list")
    router.get("/lan/devices/:id", lambda req: svc().get_device(req.params["id"]), name="lan.devices.get")
    router.post("/lan/devices/:id", lambda req: svc().update_device(req.params["id"], req.body, request_id=req.request_id),
                name="lan.devices.update", schema=DEVICE_SCHEMA)
    router.post("/lan/vendors/lookup", vendors_lookup, name="lan.vendors.lookup", schema=LOOKUP_SCHEMA)
    router.get("/lan/vendors/pending", lambda req: {"ouis": svc().pending_ouis(), "outbound_enabled": ctx.outbound.enabled()},
               name="lan.vendors.pending")
