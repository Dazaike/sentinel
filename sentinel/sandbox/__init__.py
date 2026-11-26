"""Sandbox package (Agent 7): isolated behavioral analysis safety gate.

Read-only detection of Sandboxie-Plus and Windows Sandbox, fail-closed preflight, persisted session state machine,
approval binders for ``sandbox.start`` / ``sandbox.cleanup``, normalized telemetry, evidence-based reports and restart
reconciliation. **Execution is disabled in this release** (``safety.CONTAINMENT_VERIFIED`` is a False code constant and
the production backends have no launch code). See docs/api/sandbox.md.
"""
from . import routes, safety
from .migrations import MIGRATIONS
from .service import APPROVAL_TTL_S, CLEANUP_PARAMS_SCHEMA, START_PARAMS_SCHEMA, SandboxService

__all__ = ["MIGRATIONS", "init", "register", "features", "SandboxService"]


def init(ctx):
    svc = SandboxService(ctx)
    ctx.services["sandbox"] = svc
    svc.reconcile_startup()  # local DB only: running/starting/stopping -> interrupted; nothing is resumed
    ctx.policy.register_binder("sandbox.start", svc.bind_start, params_schema=START_PARAMS_SCHEMA, ttl_s=APPROVAL_TTL_S)
    ctx.policy.register_binder("sandbox.cleanup", svc.bind_cleanup, params_schema=CLEANUP_PARAMS_SCHEMA, ttl_s=APPROVAL_TTL_S)


def register(router, ctx):
    routes.register(router, ctx)


def features(ctx):
    svc = ctx.services.get("sandbox")
    if svc is None:
        return {"sandbox.package": {"available": False, "enabled": False, "reason": "sandbox service not initialized"}}
    exec_ok = svc.execution_available()
    return {
        "sandbox.detection": {"available": True, "enabled": True,
                              "reason": "Read-only detection of Sandboxie-Plus and Windows Sandbox (files, version metadata, "
                                        "registry). No sandbox binary is ever run."},
        "sandbox.preflight": {"available": True, "enabled": True,
                              "reason": "Fail-closed containment checks; fail or unknown critical checks block start."},
        "sandbox.execution": {"available": exec_ok, "enabled": exec_ok,
                              "reason": "" if exec_ok else safety.EXECUTION_BLOCKER},
        "sandbox.telemetry": {"available": False, "enabled": False,
                              "reason": "No telemetry collector exists for the production backends; the normalized event "
                                        "model is exercised only with synthetic test fixtures."},
        "sandbox.network_simulation": {"available": False, "enabled": False, "reason": safety.SIMULATED_INTERNET_REASON},
    }
