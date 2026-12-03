"""Home network inventory package (migration 1100): devices on this PC's LAN/Wi-Fi with names, notes and camera/mic flags.

Scans are user-initiated jobs that stay on the local network; MAC vendor lookups need a ``lan.vendor_lookup`` approval
and go through the outbound pipeline. Routes: ``/lan/...`` (see routes.py).
"""
import os

from sentinel.foundation.jobs import JobType

from . import routes
from .migrations import MIGRATIONS
from .service import ACTION, JOB_SCAN, JOB_VENDORS, LOOKUP_PARAMS, LanService

__all__ = ["MIGRATIONS", "init", "register", "features", "LanService"]

SCAN_PARAMS = {"type": "object", "required": ["scan_id"], "additionalProperties": False,
               "properties": {"scan_id": {"type": "string", "pattern": r"^lns_[0-9a-f]{28}\Z"}}}


def init(ctx):
    svc = LanService(ctx)
    ctx.services["lan"] = svc
    ctx.jobs.register(JobType(JOB_SCAN, run=svc.run_scan, pool="light", timeout_s=600, params_schema=SCAN_PARAMS,
                              description="Home network scan (ping sweep, ARP table, reverse DNS, TCP port probe)"))
    ctx.jobs.register(JobType(JOB_VENDORS, run=svc.run_vendors, pool="light", timeout_s=300, params_schema=LOOKUP_PARAMS,
                              description="MAC vendor lookup at api.macvendors.com (3-byte prefixes only)"))
    ctx.policy.register_binder(ACTION, svc.bind, params_schema=LOOKUP_PARAMS, ttl_s=300)


def register(router, ctx):
    routes.register(router, ctx)


def features(ctx):
    nt = os.name == "nt"
    out = ctx.outbound.enabled()
    return {"lan.scan": {"available": nt, "enabled": nt, "reason": "ready" if nt else "Windows only"},
            "lan.vendor_lookup": {"available": True, "enabled": out, "reason": "ready" if out else "network.outbound_enabled is false"}}
