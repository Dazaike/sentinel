"""MCP gate package: policy, audit and human approval for the external MCP server (migration 1000), off by default.

The MCP server itself lives outside ``sentinel/`` (``sentinel_mcp``, started by clients over stdio or by the supervisor
for HTTP) and calls these routes before and after every tool. Routes and shapes: docs/api/mcp.md.
"""
from sentinel.foundation.jobs import JobType

from . import routes
from .migrations import MIGRATIONS
from .service import S_ENABLED, SETTING_DEFS, TEST_JOB, McpGate

__all__ = ["MIGRATIONS", "init", "register", "features", "McpGate"]

_TEST_PARAMS = {"type": "object", "additionalProperties": False,
                "properties": {"tool": {"type": "string", "minLength": 1, "maxLength": 80}, "args": {"type": "object"}}}
_TEST_ESTIMATE = {"seconds": None, "cost": None, "executes_anything": False,
                  "basis": "Starts a short-lived MCP server process and calls one tool; takes a few seconds."}


def init(ctx):
    for key, schema, default, description in SETTING_DEFS:
        ctx.settings.register(key, schema=schema, default=default, owner="mcp", description=description)
    svc = McpGate(ctx)
    ctx.services["mcpgate"] = svc
    svc.reap_running()
    ctx.jobs.register(JobType(TEST_JOB, run=svc.run_test, pool="light", timeout_s=120, params_schema=_TEST_PARAMS,
                              estimate=lambda params: dict(_TEST_ESTIMATE),
                              description="MCP self-test: spawn the MCP server, list tools and call one"))


def register(router, ctx):
    routes.register(router, ctx)


def features(ctx):
    on = bool(ctx.settings.get(S_ENABLED))
    return {"mcp.server": {"available": True, "enabled": on, "reason": "ready" if on else "switched off in Settings"}}
