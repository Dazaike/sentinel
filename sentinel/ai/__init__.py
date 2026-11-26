"""Sentinel v1 AI package (Agent 2): provider-independent AI explain, evidence-scoped chat, reasoning levels,
estimates/budgets, cache and usage. OpenAI-compatible adapter only. See docs/api/ai.md.

The AI is a second opinion: it reads investigation evidence, writes analyses plus ``ai.interpretation`` evidence,
and never changes rules, rule severity, investigations or the host.
"""
from .migrations import MIGRATIONS
from .routes import register as _register_routes
from .service import AIService


def init(ctx):
    svc = AIService(ctx)
    svc.install()
    ctx.services["ai"] = svc


def register(router, ctx):
    _register_routes(router, ctx, ctx.services["ai"])


def features(ctx):
    svc = ctx.services.get("ai")
    if svc is None:
        return {"ai.package": {"available": False, "enabled": False, "reason": "AI package not initialized"}}
    return svc.features()


__all__ = ["MIGRATIONS", "init", "register", "features"]
