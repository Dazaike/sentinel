"""Agent package: an autonomous background agent (migration 900), off by default (setting ``agent.enabled``).

Runs the installed ``omp`` CLI headless with all tools and no per-action approval, as a cancellable job per task.
Routes and shapes: docs/api/agent.md.
"""
from sentinel.foundation.jobs import JobType

from . import routes
from .migrations import MIGRATIONS
from .service import JOB, SETTING, AgentService

__all__ = ["MIGRATIONS", "init", "register", "features", "AgentService"]

_PARAMS = {"type": "object", "required": ["run_id"], "additionalProperties": False,
           "properties": {"run_id": {"type": "string", "pattern": r"^agr_[0-9a-f]{28}\Z"}}}
_ESTIMATE = {"seconds": None, "cost": None, "executes_anything": True,
             "basis": "The agent may run any command on this PC; duration depends on the task (hard limit 60 minutes)."}


def init(ctx):
    ctx.settings.register(SETTING, schema={"type": "boolean"}, default=False, owner="agent",
                          description="Allow the autonomous background agent to run any task on this PC with all tools and no "
                                      "per-action approval.")
    svc = AgentService(ctx)
    ctx.services["agent"] = svc
    ctx.jobs.register(JobType(JOB, run=svc.run_job, pool="heavy", timeout_s=3700, params_schema=_PARAMS,
                              estimate=lambda params: dict(_ESTIMATE),
                              description="Background autonomous agent run (omp CLI, all tools)"))


def register(router, ctx):
    routes.register(router, ctx)


def features(ctx):
    found = ctx.services["agent"].find_omp() is not None
    on = bool(ctx.settings.get(SETTING))
    reason = "the omp CLI was not found" if not found else "switched off in Settings" if not on else "ready"
    return {"agent.run": {"available": found, "enabled": found and on, "reason": reason}}
