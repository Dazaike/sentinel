"""Tool registry and the one wrapper every tool call goes through.

``run_tool`` = identity -> ``POST /mcp/authorize`` -> (pending approval) -> worker thread under a timeout ->
``POST /mcp/calls/:id/complete``. Sentinel decides (profile, per-tool switches, kill switch) on every call, so a change in
Settings applies to connected clients immediately.
"""
import asyncio
import functools
import hashlib
import inspect
import json
import os
import sys
import time
import weakref

import anyio
import anyio.from_thread
import anyio.to_thread

from sentinel.mcpgate.catalog import CATALOG

from . import envelope
from .client import CallCancelled, SentinelError

MAX_THREADS = 8
HINTS = {
    "tool_denied": "Ask the user to raise the MCP profile or enable this tool in Sentinel -> Settings -> MCP server.",
    "mcp_disabled": "The MCP server is switched off. A person can enable it in Sentinel -> Settings -> MCP server.",
    "agent_run_inactive": "Sentinel's own agent may only call tools during one of its active runs.",
    "sentinel_unreachable": "Start Sentinel with Sentinel.cmd, then retry.",
    "feature_unavailable": "The feature is off or not set up in Sentinel; see the message for what to enable.",
    "outbound_blocked": "Enable outbound access in Sentinel -> Settings -> Network.",
    "pending_invalid": "Call the tool again without pending_id to create a new request for a person to approve.",
    "queue_full": "Too many calls are running; wait for some to finish and retry.",
    "not_found": "Check the id with the matching list_* tool.",
    "validation_failed": "Fix the argument named in the message and retry.",
    "timeout": "The call ran longer than this tool's limit. Narrow the request or check list_jobs for background work.",
}


class ToolEntry:
    __slots__ = ("name", "fn", "cat", "params", "takes_approval", "keep_long")

    def __init__(self, name, fn, cat, params, takes_approval, keep_long=None):
        self.name, self.fn, self.cat, self.params = name, fn, cat, params
        self.takes_approval, self.keep_long = takes_approval, keep_long


TOOLS = {}


def tool(name, keep_long=None):
    """Register ``fn(c, **args) -> envelope`` as tool ``name`` (must exist in CATALOG). ``approval_id`` is an internal
    argument filled from a consumed pending approval; ``pending_id`` is added to the public signature automatically for
    tools that need a person's approval."""
    cat = CATALOG[name]

    def register(fn):
        sig = inspect.signature(fn)
        plist = list(sig.parameters.values())[1:]  # drop the client parameter
        takes = any(p.name == "approval_id" for p in plist)
        public = [p for p in plist if p.name != "approval_id"]
        if cat.needs_approval:
            public.append(inspect.Parameter("pending_id", inspect.Parameter.KEYWORD_ONLY, default=None, annotation=str | None))
        TOOLS[name] = ToolEntry(name, fn, cat, public, takes, keep_long)
        return fn
    return register


# ------------------------------------------------------------------ identity

class Identity:
    __slots__ = ("name", "version", "transport", "session_id", "run_id")

    def __init__(self, name, version, transport, session_id, run_id):
        self.name, self.version, self.transport, self.session_id, self.run_id = name, version, transport, session_id, run_id

    def body(self):
        return {"name": self.name, "version": self.version, "transport": self.transport, "session_id": self.session_id,
                "run_id": self.run_id}


def identity(ctx, client):
    """Who is calling: the MCP client's own ``clientInfo`` unless env SENTINEL_MCP_CLIENT overrides it (the autonomous
    agent's config does). The run id only ever comes from the environment, never from the client."""
    name = version = session_id = None
    try:
        info = ctx.request_context.session.client_params.clientInfo
        name, version = info.name, info.version
    except Exception:  # noqa: BLE001 - no session (tests, direct calls)
        pass
    try:
        req = ctx.request_context.request
        if req is not None:
            session_id = req.headers.get("mcp-session-id")
    except Exception:  # noqa: BLE001
        pass
    name = os.environ.get("SENTINEL_MCP_CLIENT") or name or "unknown"
    return Identity(str(name)[:100], str(version or "")[:100] or None, client.transport, session_id,
                    os.environ.get("SENTINEL_MCP_RUN") or None)


# ------------------------------------------------------------------ helpers

_limiters = weakref.WeakKeyDictionary()


def _limiter():
    loop = asyncio.get_running_loop()
    lim = _limiters.get(loop)
    if lim is None:
        lim = _limiters[loop] = anyio.CapacityLimiter(MAX_THREADS)
    return lim


async def _io(fn, *args, **kwargs):
    """Run blocking code (HTTP to Sentinel) off the event loop."""
    return await anyio.to_thread.run_sync(functools.partial(fn, *args, **kwargs), limiter=_limiter())


def args_digest(tool_name, args):
    """sha256 of the canonical JSON of ``{tool, args}`` (without pending_id): identical to the gate's digest."""
    a = {k: v for k, v in args.items() if k != "pending_id"}
    blob = json.dumps({"tool": tool_name, "args": a}, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def describe(e):
    msg = e.message
    errs = e.details.get("errors") if isinstance(e.details, dict) else None
    if errs:
        msg += " (" + "; ".join(f"{x.get('path')}: {x.get('message')}" for x in errs[:3] if isinstance(x, dict)) + ")"
    return msg


def error_from(e):
    return envelope.error(e.code, describe(e), e.hint or HINTS.get(e.code))


def _progress_callback(ctx):
    """Progress callback for worker threads: forwards to MCP progress notifications (monotonic counter; the message
    carries the job stage and percentage)."""
    state = {"n": 0}

    def cb(progress, stage):
        state["n"] += 1
        msg = stage or "working"
        if isinstance(progress, (int, float)):
            msg += f" {int(progress * 100)}%"
        try:
            anyio.from_thread.run(ctx.report_progress, state["n"], None, msg)
        except Exception:  # noqa: BLE001 - loop gone, no progress token, or call finished
            pass
    return cb


def _pending_ref(res):
    return res.get("pending", res) if isinstance(res, dict) else {}


# ------------------------------------------------------------------ the wrapper

async def run_tool(entry, client, ctx, args):
    """Authorize, execute and audit one call. Returns an envelope dict (never raises except for cancellation)."""
    cat = entry.cat
    ident = identity(ctx, client)
    args = dict(args)
    pending_id = args.pop("pending_id", None)
    call = client.for_call(progress_cb=_progress_callback(ctx))
    call.client_name = ident.name
    t0 = time.monotonic()
    try:
        auth = await _io(call.v1, "POST", "/mcp/authorize", {"tool": entry.name, "args": args, "client": ident.body()})
    except SentinelError as e:
        return envelope.finalize(error_from(e))
    except Exception as e:  # noqa: BLE001
        return envelope.error("internal", f"{type(e).__name__}: {e}")
    call_id = auth["call_id"]

    status, env, cancelled = "error", None, False
    try:
        approval_id = None
        if cat.needs_approval == "pending" and not pending_id:
            res = await _io(call.v1, "POST", "/mcp/pending", {"tool": entry.name, "args": args, "client_name": ident.name})
            env, status = envelope.approval_required(_pending_ref(res).get("id"), entry.name), "approval_required"
        else:
            if pending_id:
                res = await _io(call.v1, "POST", f"/mcp/pending/{pending_id}/consume",
                                {"args_digest": args_digest(entry.name, args)})
                approval_id = _pending_ref(res).get("approval_id") or (res.get("approval_id") if isinstance(res, dict) else None)
            kwargs = dict(args)
            if entry.takes_approval:
                kwargs["approval_id"] = approval_id
            with anyio.fail_after(cat.timeout_s):
                env = await anyio.to_thread.run_sync(functools.partial(entry.fn, call, **kwargs), abandon_on_cancel=True,
                                                     limiter=_limiter())
            env = envelope.finalize(env, entry.keep_long)
            status = "ok" if env.get("ok") else "error"
    except SentinelError as e:
        if e.code == "approval_required" and cat.needs_approval == "intel.lookup" and not pending_id:
            try:
                res = await _io(call.v1, "POST", "/mcp/pending",
                                {"tool": entry.name, "args": args, "client_name": ident.name,
                                 "approval_request": e.details})
                env, status = envelope.approval_required(_pending_ref(res).get("id"), entry.name), "approval_required"
            except SentinelError as e2:
                env = error_from(e2)
        else:
            env = error_from(e)
    except TimeoutError as e:
        status = "timeout"
        env = envelope.error("timeout", str(e) or f"{entry.name} exceeded {cat.timeout_s}s", HINTS["timeout"])
        call.cancel_event.set()
    except CallCancelled:
        status, cancelled = "cancelled", True
        env = envelope.error("cancelled", "The call was cancelled.")
    except anyio.get_cancelled_exc_class():
        status, cancelled = "cancelled", True
        call.cancel_event.set()
        env = envelope.error("cancelled", "The call was cancelled.")
    except Exception as e:  # noqa: BLE001 - a tool bug must not kill the server
        print(f"sentinel-mcp: {entry.name} failed: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        env = envelope.error("internal", f"{type(e).__name__}: {e}")

    with anyio.CancelScope(shield=True):
        if status in ("cancelled", "timeout") and call.jobs:
            with anyio.move_on_after(10):
                await _io(call.cancel_started_jobs)
        body = {"status": status, "summary": str(env.get("summary") or (env.get("error") or {}).get("message") or "")[:500],
                "result_preview": envelope.to_text(env)[:3000], "duration_ms": int((time.monotonic() - t0) * 1000)}
        if not env.get("ok") and status == "error":
            body["error_code"] = (env.get("error") or {}).get("code")
        try:
            with anyio.move_on_after(10):
                await _io(call.v1, "POST", f"/mcp/calls/{call_id}/complete", body)
        except Exception as e:  # noqa: BLE001 - never lose the result because auditing failed
            print(f"sentinel-mcp: could not complete call {call_id}: {e}", file=sys.stderr, flush=True)
    if cancelled:
        raise anyio.get_cancelled_exc_class()()
    return env
