"""Threat intelligence and cited research (Agent 3): provider adapters, bounded research jobs, sources and cache.

Package contract (docs/integration/LEDGER.md §4). ``init`` only registers settings, the job type and the
``intel.lookup`` binder: no network, no background work. Every provider request happens inside a user-initiated,
approved ``intel.research`` job.
"""
from sentinel.foundation.jobs import JobType

from .migrations import MIGRATIONS
from .providers import ALL, LOCAL, REMOTE
from .routes import register
from .service import ACTION, JOB_TYPE, LOOKUP_PARAMS_SCHEMA, IntelService


def init(ctx):
    svc = IntelService(ctx)
    ctx.services["intel"] = svc
    ctx.jobs.register(JobType(JOB_TYPE, run=svc.run_job, pool="light", timeout_s=900,
                              params_schema={"type": "object", "required": ["research_id"], "additionalProperties": False,
                                             "properties": {"research_id": {"type": "string", "pattern": r"^rsr_[0-9a-f]{28}\Z"}}},
                              description="User-initiated, approved intelligence lookups against fixed provider endpoints"))
    ctx.policy.register_binder(ACTION, svc.bind, params_schema=LOOKUP_PARAMS_SCHEMA, ttl_s=300)


def features(ctx):
    svc = ctx.services.get("intel")
    if svc is None:
        return {}
    out_on = ctx.outbound.enabled()
    remote = [p.id for p in REMOTE if svc.state(p)["configured"]]
    out = {
        "intel.lookup": {"available": True, "enabled": out_on and bool(remote),
                         "reason": ("ready: " + ", ".join(remote)) if out_on and remote else
                         ("network.outbound_enabled is false" if not out_on else "no remote provider is enabled with an API key")},
        "intel.general_search": {"available": False, "enabled": False,
                                 "reason": "no general research/vendor search provider is configured; queries are reported unsupported"},
        "intel.binary_upload": {"available": False, "enabled": False,
                                "reason": "binary upload is not implemented and the intel.binary_upload action is locked; "
                                          "only hashes and public network indicators are ever sent"},
    }
    for p in (*REMOTE, *LOCAL):
        st = svc.state(p)
        out[f"intel.provider.{p.id}"] = {"available": st["available"], "enabled": st["configured"], "reason": st["reason"]}
    return out


__all__ = ["MIGRATIONS", "init", "register", "features", "ALL"]
