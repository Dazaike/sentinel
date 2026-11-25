"""Rules package (Agent 5): rule catalog adapter, typed proposals, dry-run previews, hash-scoped exceptions,
expiry and rollback. Legacy detection in server.py stays authoritative and unchanged.

Stable interfaces for other packages (history/correlation):
- ``list_events(ctx, after=0, limit=200, types=None) -> (items, next_after)`` — the rule-event journal.
- ``current_revision(ctx) -> str`` — current rule revision (legacy source + adapter + active exceptions).
- ``sentinel.rules.hooks`` — pure functions the lead wires into server.py (see docs/api/rules.md).
"""
from . import routes
from .migrations import MIGRATIONS
from .service import ACCEPT_PARAMS_SCHEMA, APPROVAL_TTL_S, ROLLBACK_PARAMS_SCHEMA, RulesService

__all__ = ["MIGRATIONS", "init", "register", "features", "list_events", "current_revision", "RulesService"]


def init(ctx):
    svc = RulesService(ctx)
    ctx.services["rules"] = svc
    ctx.policy.register_binder("rules.accept", svc.bind_accept, params_schema=ACCEPT_PARAMS_SCHEMA, ttl_s=APPROVAL_TTL_S)
    ctx.policy.register_binder("rules.rollback", svc.bind_rollback, params_schema=ROLLBACK_PARAMS_SCHEMA, ttl_s=APPROVAL_TTL_S)


def register(router, ctx):
    routes.register(router, ctx)


def features(ctx):
    svc = ctx.services.get("rules")
    if svc is None:
        return {"rules.package": {"available": False, "enabled": False, "reason": "rules service not initialized"}}
    cat = svc.catalog()
    seen = dict(svc.engine.hooks_seen)
    return {
        "rules.catalog": {"available": cat.source_error is None, "enabled": True,
                          "reason": "" if cat.source_error is None else f"legacy rule source unavailable: {cat.source_error}"},
        "rules.proposals": {"available": True, "enabled": True, "reason": "rule_exception and severity_adjustment (exact SHA-256 scope)"},
        "rules.detection_predicates": {"available": False, "enabled": False,
                                       "reason": "The legacy engine cannot express new or refined detection predicates safely; "
                                                 "such proposals are stored as unsupported."},
        "rules.enforcement": {"available": bool(seen), "enabled": bool(seen),
                              "reason": ("server.py hooks active: " + ", ".join(sorted(seen))) if seen else
                              "Accepted exceptions take effect only after sentinel.rules.hooks is wired into server.py; "
                              "no hook call has been observed in this run."},
    }


def list_events(ctx, *, after=0, limit=200, types=None):
    """Rule-event journal (proposed, unsupported, previewed, accepted, rejected, expired, rolled_back), ``seq > after``."""
    return ctx.services["rules"].events(after=after, limit=limit, types=types)


def current_revision(ctx):
    return ctx.services["rules"].rule_revision()
