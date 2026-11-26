"""Triage package: open-ended investigations (migrations 800-899).

``search``: a typed question matched deterministically against the local data Sentinel has (processes, connections,
saved scan results, registered files, file names). ``folder``: classify, hash and statically analyse the files of a
folder and rank them with documented factors. Neither executes anything; both are cancellable jobs with hard limits.
Routes and shapes: docs/api/triage.md.
"""
from sentinel.foundation.jobs import JobType

from . import routes
from .migrations import MIGRATIONS
from .service import FOLDER_JOB, SEARCH_JOB, SETTINGS, TriageService

__all__ = ["MIGRATIONS", "init", "register", "features", "TriageService"]

_PARAMS = {"type": "object", "required": ["investigation_id"], "additionalProperties": False,
           "properties": {"investigation_id": {"type": "string", "pattern": "^inv_[A-Za-z0-9]{1,64}$"}}}
_ESTIMATE = {"seconds": None, "cost": 0, "executes_anything": False,
             "basis": "Duration depends on how much there is to look at; hard limits apply and partial results are kept."}


def init(ctx):
    for key, (schema, default, description) in SETTINGS.items():
        ctx.settings.register(key, schema=schema, default=default, description=description, owner="triage")
    svc = TriageService(ctx)
    ctx.services["triage"] = svc
    ctx.jobs.register(JobType(SEARCH_JOB, run=svc.search.run, pool="light", timeout_s=600, params_schema=_PARAMS,
                              estimate=lambda params: dict(_ESTIMATE),
                              description="Match a typed question against local processes, connections, scan results, files and file names"))
    ctx.jobs.register(JobType(FOLDER_JOB, run=svc.folder.run, pool="heavy", timeout_s=3600, params_schema=_PARAMS,
                              estimate=lambda params: dict(_ESTIMATE),
                              description="Classify, hash and statically analyse the files of a folder (nothing is executed)"))
    # Migration 800 rewrote a CHECK constraint through writable_schema: this thread's connection still holds the old
    # parsed schema, so drop it; the next use reconnects and sees the widened target types.
    ctx.db.close_thread()


def register(router, ctx):
    routes.register(router, ctx)


def features(ctx):
    static = ctx.services.get("staticanalysis") is not None
    return {
        "triage.search": {"available": True, "enabled": True,
                          "reason": "deterministic matching on local data; no network, nothing executed"},
        "triage.folder": {"available": True, "enabled": True,
                          "reason": "classifies and hashes files" + ("; PE files are analysed statically" if static
                                                                      else "; static analysis is not installed, so files are only hashed and listed")},
    }
