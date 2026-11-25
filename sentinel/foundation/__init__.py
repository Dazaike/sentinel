"""Sentinel v1 foundation: storage, HTTP layer, jobs, approvals, audit, artifacts, evidence and safe outbound.

The foundation follows the same package contract as feature packages (LEDGER §4) except that its core
services are constructed by ``sentinel.app.build_app`` rather than by an ``init`` function.
"""
from .migrations import MIGRATIONS
from .routes import register


def features(ctx):
    legacy_reason = getattr(ctx.legacy, "reason", None)
    return {
        "foundation.jobs": {"available": True, "enabled": True, "reason": "light/heavy job pools"},
        "foundation.sse": {"available": True, "enabled": True, "reason": "header-authenticated event streams with polling fallback"},
        "foundation.credentials": ctx.credentials.feature(),
        "foundation.legacy": {"available": legacy_reason is None, "enabled": legacy_reason is None,
                              "reason": legacy_reason or "attached to the live monitor"},
        "network.outbound": ctx.outbound.feature(),
    }


__all__ = ["MIGRATIONS", "register", "features"]
