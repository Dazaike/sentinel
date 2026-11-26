"""Hooks the lead wires into server.py (like rules D8). Each call is O(1) and returns immediately:

- ``record_live(app, procs, conns, ts)`` — after ``LIVE.update(...)`` in ``live_loop`` (graded snapshot);
- ``record_live_error(app, message)`` — in ``live_loop``'s ``except`` branch;
- ``record_module(app, mid, result)`` — after ``save_result(mid)`` in ``run_module`` (raw result, no exclusions).

They only put a reference on a bounded queue (dropping and counting when full or throttled); a single background
worker started by ``sentinel.history.init`` writes to the local SQLite database. No hashing, no network, no AI.
They never raise: with no app (v1 failed to start) or no history package they do nothing.
Exact server.py patch: docs/api/history.md §9.
"""


def recorder_for(app):
    """The history recorder of a built v1 App, or None."""
    try:
        svc = app.ctx.services.get("history")
    except AttributeError:
        return None
    return getattr(svc, "recorder", None)


def record_live(app, procs, conns, ts):
    try:
        rec = recorder_for(app)
        return rec.offer_live(procs, conns, ts) if rec is not None else False
    except Exception:  # noqa: BLE001 - never break the live loop
        return False


def record_live_error(app, message):
    try:
        rec = recorder_for(app)
        return rec.offer_error("live", message) if rec is not None else False
    except Exception:  # noqa: BLE001
        return False


def record_module(app, mid, result):
    try:
        rec = recorder_for(app)
        return rec.offer_module(mid, result) if rec is not None else False
    except Exception:  # noqa: BLE001
        return False
