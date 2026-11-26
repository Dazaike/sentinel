"""Sandbox package: behavioral analysis of a staged copy of a file inside a dedicated Sandboxie-Plus box.

Live readiness gate (no "verified" constant), fail-closed preflight, approval-gated setup steps, persisted session state
machine, approvals for ``sandbox.start`` / ``sandbox.cleanup`` / ``sandbox.setup``, a polling telemetry collector,
evidence-based reports and restart reconciliation. Windows Sandbox is detection-only. See docs/api/sandbox.md.
"""
from . import routes, safety
from .migrations import MIGRATIONS
from .service import (APPROVAL_TTL_S, CLEANUP_PARAMS_SCHEMA, SETUP_PARAMS_SCHEMA, START_PARAMS_SCHEMA, SandboxService)

__all__ = ["MIGRATIONS", "init", "register", "features", "SandboxService"]

ACK_DESCRIPTION = ("You accept that Sandboxie-Plus shares this PC's Windows kernel and is not a virtual machine, so running "
                   "a file in it is not VM-grade isolation. Required before the sandbox lab will run any file.")


def init(ctx):
    ctx.settings.register(safety.ACK_SETTING, schema={"type": "boolean"}, default=False, description=ACK_DESCRIPTION,
                          owner="sandbox")
    svc = SandboxService(ctx)
    ctx.services["sandbox"] = svc
    svc.reconcile_startup()  # local DB only: running/starting/stopping -> interrupted; nothing is resumed
    ctx.policy.register_binder("sandbox.start", svc.bind_start, params_schema=START_PARAMS_SCHEMA, ttl_s=APPROVAL_TTL_S)
    ctx.policy.register_binder("sandbox.cleanup", svc.bind_cleanup, params_schema=CLEANUP_PARAMS_SCHEMA, ttl_s=APPROVAL_TTL_S)
    ctx.policy.register_binder("sandbox.setup", svc.bind_setup, params_schema=SETUP_PARAMS_SCHEMA, ttl_s=APPROVAL_TTL_S)


def register(router, ctx):
    routes.register(router, ctx)


def features(ctx):
    svc = ctx.services.get("sandbox")
    if svc is None:
        return {"sandbox.package": {"available": False, "enabled": False, "reason": "sandbox service not initialized"}}
    exec_ok = svc.execution_available()
    status = svc.status_view()
    reason = status["execution"]["reason"]
    return {
        "sandbox.detection": {"available": True, "enabled": True,
                              "reason": "Read-only detection of Sandboxie-Plus and Windows Sandbox (files, version metadata, "
                                        "registry, service state)."},
        "sandbox.preflight": {"available": True, "enabled": True,
                              "reason": "Fail-closed checks; any check that is not a pass blocks the run."},
        "sandbox.execution": {"available": exec_ok, "enabled": exec_ok,
                              "reason": "" if exec_ok else (reason or "the sandbox is not ready; see the setup checklist")},
        "sandbox.telemetry": {"available": True, "enabled": True,
                              "reason": "Sandboxie: programs started (polled) and files created, changed or deleted in the box. "
                                        "Registry, network and module activity are not observed."},
        "sandbox.network_simulation": {"available": False, "enabled": False, "reason": safety.SIMULATED_INTERNET_REASON},
    }
