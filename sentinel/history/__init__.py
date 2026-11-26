"""History & correlation package (Agent 9): observation recording, unified timeline, identity history, baselines,
evidence graph, watchlists, false-positive journal, detector health, replay, reports and retention.

Local only: no network, no AI unless the user explicitly requests an AI replay (through the AI package's own gates).
Interfaces for server.py: ``sentinel.history.hooks`` (see docs/api/history.md §9).
"""
from sentinel.foundation.jobs import JobType

from . import routes
from .baselines import APPROVE_PARAMS_SCHEMA
from .export import EXPORT_RAW_PARAMS_SCHEMA, bind_export_raw
from .migrations import MIGRATIONS
from .service import CLEANUP_PARAMS_SCHEMA, HistoryService

__all__ = ["MIGRATIONS", "init", "register", "features", "HistoryService"]

SETTINGS = (
    ("history.recording_enabled", {"type": "boolean"}, True,
     "Record live observations and finished scan results into local history (local SQLite only)."),
    ("history.throttle_s", {"type": "integer", "minimum": 5, "maximum": 3600}, 60,
     "Write last_seen for an unchanged process or connection at most once per this many seconds (changes are written at once)."),
    ("history.retention_days", {"type": "integer", "minimum": 1, "maximum": 3650}, 90,
     "Default cutoff for POST /storage/cleanup (approval required; nothing is deleted automatically)."),
)


def init(ctx):
    for key, schema, default, desc in SETTINGS:
        ctx.settings.register(key, schema=schema, default=default, description=desc, owner="history")
    svc = HistoryService(ctx)
    ctx.services["history"] = svc
    ctx.policy.register_binder("history.baseline_approve", svc.baselines.bind_approve, params_schema=APPROVE_PARAMS_SCHEMA, ttl_s=300)
    ctx.policy.register_binder("history.export_raw", bind_export_raw, params_schema=EXPORT_RAW_PARAMS_SCHEMA, ttl_s=300)
    ctx.policy.register_binder("history.storage_cleanup", svc.bind_cleanup, params_schema=CLEANUP_PARAMS_SCHEMA, ttl_s=300)
    ctx.jobs.register(JobType("history.replay_rules", run=svc.replays.run_rules, pool="light", timeout_s=120,
                              params_schema={"type": "object", "required": ["investigation_id", "replay_id"],
                                             "additionalProperties": False,
                                             "properties": {"investigation_id": {"type": "string"}, "replay_id": {"type": "string"}}},
                              estimate=lambda params: {"seconds": None, "cost": None, "executes_anything": False},
                              description="Replay legacy deterministic rules on stored evidence"))


def register(router, ctx):
    routes.register(router, ctx)


def features(ctx):
    svc = ctx.services.get("history")
    if svc is None:
        return {"history.package": {"available": False, "enabled": False, "reason": "history service not initialized"}}
    st = svc.recorder.stats
    try:
        rec_on = bool(ctx.settings.get("history.recording_enabled"))
    except KeyError:
        rec_on = False
    try:
        funcs = (ctx.legacy.rules_source() or {}).get("functions") or {}
        replay_ok, replay_reason = bool(funcs), "" if funcs else "legacy rule functions are not attached"
    except Exception:  # noqa: BLE001
        replay_ok, replay_reason = False, "the legacy monitor is not attached"
    ai = ctx.services.get("ai") is not None
    hook = st["live_calls"] > 0
    return {
        "history.recording": {"available": svc.recorder.alive, "enabled": rec_on and hook,
                              "reason": ("live hook active" if hook else
                                         "no live snapshot received in this run: wire sentinel.history.hooks into server.py "
                                         "(docs/api/history.md §9)") + ("" if rec_on else "; disabled by history.recording_enabled")},
        "history.timeline": {"available": True, "enabled": True, "reason": "investigation evidence plus recorded observations"},
        "history.baselines": {"available": True, "enabled": True, "reason": "draft until approved (history.baseline_approve)"},
        "history.graph": {"available": True, "enabled": True, "reason": "bounded (depth <= 4, <= 500 nodes)"},
        "history.watchlists": {"available": True, "enabled": True, "reason": "local notifications only"},
        "history.replay_rules": {"available": replay_ok, "enabled": replay_ok, "reason": replay_reason or "never executes anything"},
        "history.replay_ai": {"available": ai, "enabled": ai,
                              "reason": "submitted through the AI package (cloud needs ai.cloud_transfer approval)" if ai
                              else "the AI package is not installed"},
        "history.export": {"available": True, "enabled": True, "reason": "md/json/html; raw data needs history.export_raw approval"},
        "history.storage_cleanup": {"available": True, "enabled": True, "reason": "approval history.storage_cleanup required"},
    }
