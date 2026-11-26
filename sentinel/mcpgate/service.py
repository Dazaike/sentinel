"""MCP gate: authorization, audit, pending human approvals and connection helpers for the external MCP server process.

The MCP server (``sentinel_mcp``, outside this package) is a loopback client of the running Sentinel. It asks this gate
before every tool or resource call (``authorize``) and reports the outcome afterwards (``complete``), so every setting
change applies to connected clients at once and every call is audited here. Nothing in this module starts a process or
opens a socket.
"""
import importlib.metadata
import importlib.util
import json
import os
import secrets
import sys
import threading
from datetime import timedelta

from sentinel.foundation.errors import ApiError, ApprovalInvalid, Conflict, FeatureUnavailable, NotFound, QueueFull
from sentinel.foundation.util import digest, dumps, iso, loads, new_id, parse_iso

from .catalog import AGENT_CLIENT, CATALOG, TIERS

S_ENABLED = "mcp.enabled"
S_PROFILE = "mcp.profile"
S_AGENT_PROFILE = "mcp.agent_profile"
S_DISABLED = "mcp.disabled_tools"
S_REMEDIATION = "mcp.remediation_tools"
S_HTTP_ENABLED = "mcp.http_enabled"
S_HTTP_PORT = "mcp.http_port"
TOKEN_CREDENTIAL = "mcp.http_token"
TEST_JOB = "mcp.test"

PENDING_TTL_S = 900  # a pending request waits this long for a person
APPROVED_TTL_S = 300  # an approved request must be used within this long (the Sentinel approval TTL)
MAX_RUNNING_PER_CLIENT = 16
MAX_CALLS_KEPT = 5000
MAX_EVENTS_KEPT = 1000
CLIENT_KEEP_DAYS = 7
PREVIEW_CAP = 4000
HEARTBEAT_LIVE_S = 20
CLIENT_NAMES = {"omp": "omp", "claude_code": "claude-code", "codex": "codex", "generic": "mcp-client"}
STARTUP_NOTE = ("stdio servers are started by your MCP client from the command under Connection. Sentinel starts the HTTP "
                "server itself while it is enabled.")
DENY_TEXT = {
    "profile": "{tool} needs the {tier} profile and this client runs under {profile}",
    "disabled": "{tool} is switched off in Settings -> MCP server",
    "not_enabled": "{tool} is a remediation tool and must be individually enabled in Settings -> MCP server",
}

PROFILES = list(TIERS)
SETTING_DEFS = (
    (S_ENABLED, {"type": "boolean"}, False,
     "Master switch for the MCP server. Off: every MCP call is refused. Clients connect only when you set them up."),
    (S_PROFILE, {"type": "string", "enum": PROFILES}, "read_only",
     "Highest tool tier external MCP clients may use: read_only, investigation or remediation."),
    (S_AGENT_PROFILE, {"type": "string", "enum": PROFILES}, "investigation",
     "Highest tool tier Sentinel's own autonomous agent may use through MCP."),
    (S_DISABLED, {"type": "array", "items": {"type": "string", "maxLength": 80}, "maxItems": 200}, [],
     "MCP tools that are blocked whatever the profile."),
    (S_REMEDIATION, {"type": "array", "items": {"type": "string", "maxLength": 80}, "maxItems": 200}, [],
     "Remediation-tier MCP tools that are individually enabled (each call still needs a person's approval)."),
    (S_HTTP_ENABLED, {"type": "boolean"}, False, "Serve MCP over HTTP on 127.0.0.1 (bearer token) in addition to stdio."),
    (S_HTTP_PORT, {"type": "integer", "minimum": 1024, "maximum": 65535}, 8766, "Loopback port for the MCP HTTP transport."),
)


def _cap(text, n):
    text = "" if text is None else str(text)
    return text if len(text) <= n else text[:n - 1] + "\u2026"


def _pack(obj, cap=PREVIEW_CAP):
    """JSON text of ``obj`` that always stays valid JSON and within ``cap`` characters."""
    s = dumps(obj)
    return s if len(s) <= cap else dumps({"_truncated": True, "preview": s[:cap - 60]})


def _unpack(s, default=None):
    try:
        return loads(s, default)
    except ValueError:
        return s


def _quote(arg):
    return f'"{arg}"' if any(c.isspace() for c in arg) else arg


def _tool_out(t):
    return {"name": t.name, "tier": t.tier, "title": t.title, "description": t.description, "long_running": t.long_running,
            "timeout_s": t.timeout_s, "needs_approval": t.needs_approval}


class McpGate:
    def __init__(self, ctx):
        self.ctx = ctx
        self._lock = threading.Lock()
        self._transport = {}  # "stdio" | "http" -> {"pid", "port", "version", "started_at", "last_seen"(datetime)}

    # -- settings and policy

    def _cfg(self):
        s = self.ctx.settings
        return {"enabled": bool(s.get(S_ENABLED)), "profile": s.get(S_PROFILE), "agent_profile": s.get(S_AGENT_PROFILE),
                "disabled": set(s.get(S_DISABLED)), "remediation": set(s.get(S_REMEDIATION))}

    @staticmethod
    def _profile_for(cfg, client_name):
        return cfg["agent_profile"] if client_name == AGENT_CLIENT else cfg["profile"]

    @staticmethod
    def _reason(cfg, tool, profile):
        """None when ``profile`` may call ``tool`` (kill switch not considered), else profile|disabled|not_enabled."""
        if TIERS[tool.tier] > TIERS[profile]:
            return "profile"
        if tool.name in cfg["disabled"]:
            return "disabled"
        if tool.tier == "remediation" and tool.name not in cfg["remediation"]:
            return "not_enabled"
        return None

    def policy(self, client):
        cfg = self._cfg()
        profile = self._profile_for(cfg, client)
        tools = []
        for t in CATALOG.values():
            reason = "mcp_disabled" if not cfg["enabled"] else self._reason(cfg, t, profile)
            tools.append({**_tool_out(t), "allowed": reason is None, "reason": reason})
        return {"enabled": cfg["enabled"], "client": client, "profile": profile, "tools": tools}

    def tools(self):
        """Catalog with the effective state for external clients, ignoring the master switch so it can be configured first."""
        cfg = self._cfg()
        items = []
        for t in CATALOG.values():
            reason = self._reason(cfg, t, cfg["profile"])
            items.append({**_tool_out(t), "effective": {"allowed": reason is None, "reason": reason},
                          "disabled": t.name in cfg["disabled"], "remediation_enabled": t.name in cfg["remediation"]})
        return {"enabled": cfg["enabled"], "profile": cfg["profile"], "agent_profile": cfg["agent_profile"], "items": items}

    # -- call lifecycle

    def _deny(self, tool, client, profile, code, message, details, args, request_id, status=403):
        now = iso(self.ctx.clock.now())
        cid = new_id("mcc")
        safe, _ = self.ctx.redactor.redact(args)
        with self.ctx.db.transaction():
            self.ctx.db.execute(
                "INSERT INTO mcp_calls(id, ts, client_name, client_version, transport, session_id, tool, tier, profile, status,"
                " args, summary, error_code, duration_ms, finished_at) VALUES (?,?,?,?,?,?,?,?,?,'denied',?,?,?,0,?)",
                (cid, now, client["name"], client.get("version"), client["transport"], client.get("session_id"), tool.name,
                 tool.tier, profile, _pack(safe), _cap(message, 500), code, now))
            self._touch_client(client, now, calls=1)
            self.ctx.audit.record("execution", "mcp.tool.denied", outcome="denied", actor="mcp", target=tool.name,
                                  request_id=request_id,
                                  details={"call_id": cid, "reason": code, "tier": tool.tier, "profile": profile,
                                           "client": client["name"], "transport": client["transport"], "args": safe})
        raise ApiError(code, message, status=status, details=details)

    def authorize(self, body, request_id=None):
        ctx = self.ctx
        tool = CATALOG.get(body["tool"])
        if tool is None:
            raise NotFound(f"tool {_cap(body['tool'], 80)}")
        client, args = body["client"], body.get("args") or {}
        cfg = self._cfg()
        profile = self._profile_for(cfg, client["name"])
        if not cfg["enabled"]:
            self._deny(tool, client, profile, "mcp_disabled", "the MCP server is switched off in Settings -> MCP server",
                       {"tool": tool.name}, args, request_id)
        if client["name"] == AGENT_CLIENT:
            agent, run_id = ctx.services.get("agent"), client.get("run_id")
            if not run_id or agent is None or not agent.is_active(run_id):
                self._deny(tool, client, profile, "agent_run_inactive",
                           "sentinel-agent may call tools only during an active agent run",
                           {"tool": tool.name, "run_id": run_id}, args, request_id)
        reason = self._reason(cfg, tool, profile)
        if reason:
            self._deny(tool, client, profile, "tool_denied", DENY_TEXT[reason].format(tool=tool.name, tier=tool.tier, profile=profile),
                       {"reason": reason, "tool": tool.name, "profile": profile, "tier": tool.tier}, args, request_id)
        now = ctx.clock.now()
        safe, _ = ctx.redactor.redact(args)
        cid = new_id("mcc")
        with ctx.db.transaction():
            running = ctx.db.scalar("SELECT COUNT(*) FROM mcp_calls WHERE status = 'running' AND client_name = ? AND ts > ?",
                                    (client["name"], iso(now - timedelta(hours=1))))
            if running >= MAX_RUNNING_PER_CLIENT:
                raise QueueFull("mcp")
            ctx.db.execute(
                "INSERT INTO mcp_calls(id, ts, client_name, client_version, transport, session_id, tool, tier, profile, status, args)"
                " VALUES (?,?,?,?,?,?,?,?,?,'running',?)",
                (cid, iso(now), client["name"], client.get("version"), client["transport"], client.get("session_id"), tool.name,
                 tool.tier, profile, _pack(safe)))
            self._touch_client(client, iso(now), calls=1)
            ctx.audit.record("execution", "mcp.tool.call", actor="mcp", target=tool.name, request_id=request_id,
                             details={"call_id": cid, "tier": tool.tier, "profile": profile, "client": client["name"],
                                      "transport": client["transport"], "args": safe})
        return {"call_id": cid, "profile": profile, "tier": tool.tier, "needs_approval": tool.needs_approval}

    def complete(self, call_id, body, request_id=None):
        ctx = self.ctx
        row = ctx.db.query_one("SELECT * FROM mcp_calls WHERE id = ?", (call_id,))
        if row is None:
            raise NotFound("MCP call")
        if row["status"] != "running":
            return self._call_out(row)
        now = ctx.clock.now()
        status = body["status"]
        duration = body.get("duration_ms")
        if duration is None:
            duration = max(0, int((now - parse_iso(row["ts"])).total_seconds() * 1000))
        preview = ctx.redactor.text(_cap(body.get("result_preview"), 20000))[0] if body.get("result_preview") else None
        summary = ctx.redactor.text(_cap(body.get("summary"), 500))[0] if body.get("summary") else None
        with ctx.db.transaction():
            n = ctx.db.execute(
                "UPDATE mcp_calls SET status = ?, result_preview = ?, summary = ?, error_code = ?, duration_ms = ?, finished_at = ?"
                " WHERE id = ? AND status = 'running'",
                (status, _cap(preview, PREVIEW_CAP) if preview else None, summary, body.get("error_code"), duration,
                 iso(now), call_id)).rowcount
            if n:
                outcome = "ok" if status == "ok" else status if status in ("cancelled", "approval_required") else "error"
                ctx.audit.record("execution", "mcp.tool.finish", outcome=outcome, actor="mcp", target=row["tool"],
                                 request_id=request_id,
                                 details={"call_id": call_id, "status": status, "duration_ms": duration,
                                          "error_code": body.get("error_code"), "client": row["client_name"]})
            self._prune(now)
        return self._call_out(ctx.db.query_one("SELECT * FROM mcp_calls WHERE id = ?", (call_id,)))

    def _prune(self, now):
        db = self.ctx.db
        if db.scalar("SELECT COUNT(*) FROM mcp_calls") > MAX_CALLS_KEPT:
            db.execute("DELETE FROM mcp_calls WHERE id NOT IN (SELECT id FROM mcp_calls ORDER BY ts DESC, id DESC LIMIT ?)",
                       (MAX_CALLS_KEPT,))
        db.execute("DELETE FROM mcp_clients WHERE last_seen < ?", (iso(now - timedelta(days=CLIENT_KEEP_DAYS)),))

    def _touch_client(self, client, now_iso, *, calls):
        key = "|".join((client["transport"], client["name"], client.get("version") or "", client.get("session_id") or ""))
        self.ctx.db.execute(
            "INSERT INTO mcp_clients(key, name, version, transport, session_id, first_seen, last_seen, calls) VALUES (?,?,?,?,?,?,?,?)"
            " ON CONFLICT(key) DO UPDATE SET last_seen = excluded.last_seen, calls = calls + excluded.calls",
            (key, client["name"], client.get("version"), client["transport"], client.get("session_id"), now_iso, now_iso, calls))

    @staticmethod
    def _call_out(r):
        return {"id": r["id"], "ts": r["ts"], "client_name": r["client_name"], "client_version": r["client_version"],
                "transport": r["transport"], "session_id": r["session_id"], "tool": r["tool"], "tier": r["tier"],
                "profile": r["profile"], "status": r["status"], "args": _unpack(r["args"], {}),
                "result_preview": r["result_preview"], "summary": r["summary"], "error_code": r["error_code"],
                "duration_ms": r["duration_ms"], "finished_at": r["finished_at"]}

    def list_calls(self, *, tool=None, status=None, client=None, limit=50, offset=0):
        where, params = [], []
        for col, val in (("tool", tool), ("status", status), ("client_name", client)):
            if val:
                where.append(f"{col} = ?")
                params.append(val)
        w = (" WHERE " + " AND ".join(where)) if where else ""
        total = self.ctx.db.scalar(f"SELECT COUNT(*) FROM mcp_calls{w}", params)
        rows = self.ctx.db.query(f"SELECT * FROM mcp_calls{w} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?", [*params, limit, offset])
        return [self._call_out(r) for r in rows], total

    def reap_running(self):
        """Restart recovery: calls still ``running`` belonged to a process that is gone."""
        now = iso(self.ctx.clock.now())
        n = self.ctx.db.execute("UPDATE mcp_calls SET status = 'interrupted', finished_at = ? WHERE status = 'running'", (now,)).rowcount
        if n:
            self.event("info", "gate", f"{n} MCP call(s) were still running when Sentinel stopped and were marked interrupted")
        return n

    # -- pending human approvals

    def _expire(self):
        now = self.ctx.clock.now()
        db = self.ctx.db
        db.execute("UPDATE mcp_pending SET status = 'expired' WHERE status = 'pending' AND created_at <= ?",
                   (iso(now - timedelta(seconds=PENDING_TTL_S)),))
        db.execute("UPDATE mcp_pending SET status = 'expired' WHERE status = 'approved' AND decided_at <= ?",
                   (iso(now - timedelta(seconds=APPROVED_TTL_S)),))

    @staticmethod
    def args_digest(tool, args):
        """sha256 of canonical JSON of ``{"tool", "args"}`` without ``pending_id`` (the MCP process computes the same)."""
        return digest({"tool": tool, "args": {k: v for k, v in args.items() if k != "pending_id"}})

    def create_pending(self, body, request_id=None):
        ctx = self.ctx
        tool = CATALOG.get(body["tool"])
        if tool is None:
            raise NotFound(f"tool {_cap(body['tool'], 80)}")
        if tool.tier != "remediation" and not tool.needs_approval:
            raise ApiError("bad_request", f"{tool.name} does not need a person's approval")
        args = body.get("args") or {}
        request = body.get("approval_request")
        dg = self.args_digest(tool.name, args)
        self._expire()
        existing = ctx.db.query_one("SELECT * FROM mcp_pending WHERE status = 'pending' AND args_digest = ? AND client_name = ?",
                                    (dg, body["client_name"]))
        if existing:
            return self._pending_out(existing)
        safe, _ = ctx.redactor.redact(args)
        safe_req, _ = ctx.redactor.redact(request) if request else (None, None)
        pid, now = new_id("mcp"), iso(ctx.clock.now())
        with ctx.db.transaction():
            ctx.db.execute("INSERT INTO mcp_pending(id, tool, args, args_digest, approval_request, status, client_name, created_at)"
                           " VALUES (?,?,?,?,?,'pending',?,?)",
                           (pid, tool.name, _pack(safe, 16000), dg, dumps(safe_req) if request else None, body["client_name"], now))
            ctx.audit.record("approval", "mcp.pending.create", actor="mcp", target=pid, request_id=request_id,
                             details={"tool": tool.name, "client": body["client_name"], "args_digest": dg})
        return self.get_pending(pid)

    def _pending_out(self, r):
        expires = None
        if r["status"] == "pending":
            expires = iso(parse_iso(r["created_at"]) + timedelta(seconds=PENDING_TTL_S))
        elif r["status"] == "approved":
            expires = iso(parse_iso(r["decided_at"]) + timedelta(seconds=APPROVED_TTL_S))
        t = CATALOG.get(r["tool"])
        return {"id": r["id"], "tool": r["tool"], "tier": t.tier if t else None, "title": t.title if t else r["tool"],
                "args": _unpack(r["args"], {}), "args_digest": r["args_digest"],
                "approval_request": _unpack(r["approval_request"]), "approval_id": r["approval_id"], "status": r["status"],
                "client_name": r["client_name"], "created_at": r["created_at"], "decided_at": r["decided_at"],
                "consumed_at": r["consumed_at"], "expires_at": expires}

    def list_pending(self, *, status=None, limit=50, offset=0):
        self._expire()
        w, p = ("WHERE status = ?", [status]) if status else ("", [])
        total = self.ctx.db.scalar(f"SELECT COUNT(*) FROM mcp_pending {w}", p)
        rows = self.ctx.db.query(f"SELECT * FROM mcp_pending {w} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?", [*p, limit, offset])
        return [self._pending_out(r) for r in rows], total

    def get_pending(self, pid):
        self._expire()
        row = self.ctx.db.query_one("SELECT * FROM mcp_pending WHERE id = ?", (pid,))
        if row is None:
            raise NotFound("pending action")
        return self._pending_out(row)

    def decide(self, pid, decision, approval_id=None, request_id=None):
        ctx = self.ctx
        pending = self.get_pending(pid)
        if pending["status"] != "pending":
            raise Conflict("this request is no longer waiting for a decision", details={"status": pending["status"]})
        approve = decision == "approve"
        if approve and pending["approval_request"]:
            if not approval_id:
                raise ApiError("bad_request", "approving this request needs an approval_id issued in Sentinel")
            approval = ctx.approvals.get(approval_id)
            if approval["action"] != pending["approval_request"].get("action"):
                raise ApprovalInvalid("wrong_action")
            if approval["status"] != "active":
                raise ApprovalInvalid(approval["status"])
        now = iso(ctx.clock.now())
        with ctx.db.transaction():
            n = ctx.db.execute("UPDATE mcp_pending SET status = ?, decided_at = ?, approval_id = ? WHERE id = ? AND status = 'pending'",
                               ("approved" if approve else "denied", now, approval_id if approve else None, pid)).rowcount
            if not n:
                raise Conflict("this request is no longer waiting for a decision")
            ctx.audit.record("approval", "mcp.pending.approve" if approve else "mcp.pending.deny",
                             outcome="ok" if approve else "denied", actor="user", target=pid, request_id=request_id,
                             details={"tool": pending["tool"], "approval_id": approval_id if approve else None})
        return self.get_pending(pid)

    def consume(self, pid, args_digest, request_id=None):
        ctx = self.ctx
        self._expire()
        now = ctx.clock.now()
        cutoff = iso(now - timedelta(seconds=APPROVED_TTL_S))
        n = ctx.db.execute("UPDATE mcp_pending SET status = 'consumed', consumed_at = ? WHERE id = ? AND status = 'approved'"
                           " AND decided_at > ? AND args_digest = ?", (iso(now), pid, cutoff, args_digest)).rowcount
        row = ctx.db.query_one("SELECT * FROM mcp_pending WHERE id = ?", (pid,))
        if row is None:
            raise NotFound("pending action")
        if n:
            ctx.audit.record("approval", "mcp.pending.consume", actor="mcp", target=pid, request_id=request_id,
                             details={"tool": row["tool"], "approval_id": row["approval_id"]})
            return {"id": pid, "tool": row["tool"], "approval_id": row["approval_id"], "status": "consumed"}
        if row["status"] == "consumed":
            reason = "consumed"
        elif row["status"] == "expired":
            reason = "expired"
        elif row["status"] != "approved":
            reason = "not_approved"
        else:
            reason = "digest_mismatch"
        ctx.audit.record("approval", "mcp.pending.consume", outcome="rejected", actor="mcp", target=pid, request_id=request_id,
                         details={"tool": row["tool"], "reason": reason})
        raise ApiError("pending_invalid", "this approval cannot be used for this call", status=403, details={"reason": reason})

    # -- events, heartbeat, status

    def event(self, level, source, message):
        ctx = self.ctx
        msg = ctx.redactor.text(_cap(message, 2000))[0]
        ctx.db.execute("INSERT INTO mcp_events(ts, level, source, message) VALUES (?,?,?,?)",
                       (iso(ctx.clock.now()), level, _cap(source, 80), msg))
        ctx.db.execute("DELETE FROM mcp_events WHERE id <= (SELECT MAX(id) FROM mcp_events) - ?", (MAX_EVENTS_KEPT,))

    def list_events(self, *, level=None, limit=50, offset=0):
        w, p = ("WHERE level = ?", [level]) if level else ("", [])
        total = self.ctx.db.scalar(f"SELECT COUNT(*) FROM mcp_events {w}", p)
        rows = self.ctx.db.query(f"SELECT id, ts, level, source, message FROM mcp_events {w} ORDER BY id DESC LIMIT ? OFFSET ?",
                                 [*p, limit, offset])
        return rows, total

    def heartbeat(self, body):
        now = self.ctx.clock.now()
        state = {"pid": body.get("pid"), "port": body.get("port"), "version": body.get("version"),
                 "started_at": body.get("started_at"), "last_seen": now}
        with self._lock:
            self._transport[body["transport"]] = state
        client = body.get("client")
        if client:
            self._touch_client({"name": client["name"], "version": client.get("version"), "transport": body["transport"],
                                "session_id": client.get("session_id")}, iso(now), calls=0)
        return {"ok": True}

    def _transport_state(self, name):
        with self._lock:
            state = self._transport.get(name)
            return dict(state) if state else None

    @staticmethod
    def sdk():
        installed = importlib.util.find_spec("mcp") is not None
        version = None
        if installed:
            try:
                version = importlib.metadata.version("mcp")
            except importlib.metadata.PackageNotFoundError:
                pass
        return {"installed": installed, "version": version}

    def status(self):
        ctx, db = self.ctx, self.ctx.db
        cfg, now = self._cfg(), ctx.clock.now()
        self._expire()
        since = iso(now - timedelta(hours=24))
        sdk = self.sdk()
        port = ctx.settings.get(S_HTTP_PORT)
        http_on = bool(ctx.settings.get(S_HTTP_ENABLED))
        stdio, http = self._transport_state("stdio"), self._transport_state("http")
        stdio_seen = db.scalar("SELECT MAX(last_seen) FROM mcp_clients WHERE transport = 'stdio'")
        stdio_live = stdio["last_seen"] if stdio else None
        running = bool(http) and (now - http["last_seen"]).total_seconds() < HEARTBEAT_LIVE_S
        uptime = None
        if running and http["started_at"]:
            try:
                uptime = max(0, int((now - parse_iso(http["started_at"])).total_seconds()))
            except ValueError:
                pass
        if running:
            reason = None
        elif not cfg["enabled"]:
            reason = "the MCP server is switched off"
        elif not http_on:
            reason = "the HTTP transport is switched off"
        elif not sdk["installed"]:
            reason = "the MCP SDK is not installed"
        elif not ctx.credentials.available:
            reason = "secure credential store unavailable"
        elif port == ctx.config.port:
            reason = "the HTTP port must differ from Sentinel's own port"
        else:
            reason = "not running yet; see the Server log tab"
        clients = db.query("SELECT name, version, transport, session_id, first_seen, last_seen, calls FROM mcp_clients"
                           " WHERE last_seen > ? ORDER BY last_seen DESC LIMIT 50", (since,))
        return {
            "enabled": cfg["enabled"], "sdk": sdk, "profile": cfg["profile"], "agent_profile": cfg["agent_profile"],
            "transports": {
                "stdio": {"seen": bool(stdio or stdio_seen),
                          "last_seen": iso(stdio_live) if stdio_live else stdio_seen,
                          "pid": stdio["pid"] if stdio else None},
                "http": {"enabled": http_on, "port": port, "running": running, "pid": http["pid"] if running else None,
                         "started_at": http["started_at"] if running else None, "uptime_s": uptime,
                         "url": f"http://127.0.0.1:{port}/mcp", "last_seen": iso(http["last_seen"]) if http else None,
                         "reason": reason}},
            "counts": {"calls_24h": db.scalar("SELECT COUNT(*) FROM mcp_calls WHERE ts > ?", (since,)),
                       "errors_24h": db.scalar("SELECT COUNT(*) FROM mcp_calls WHERE ts > ? AND status IN ('error', 'timeout')", (since,)),
                       "denied_24h": db.scalar("SELECT COUNT(*) FROM mcp_calls WHERE ts > ? AND status = 'denied'", (since,)),
                       "pending": db.scalar("SELECT COUNT(*) FROM mcp_pending WHERE status = 'pending'")},
            "clients": clients, "startup_note": STARTUP_NOTE}

    # -- connection helpers

    @staticmethod
    def repo_root():
        return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

    @staticmethod
    def python_exe():
        """The interpreter running Sentinel, with the windowless ``pythonw.exe`` swapped for ``python.exe`` (stdio needs a console)."""
        exe = sys.executable
        head, tail = os.path.split(exe)
        return os.path.join(head, "python.exe") if tail.lower() == "pythonw.exe" else exe

    def script_path(self):
        return os.path.join(self.repo_root(), "mcp_server.py")

    def http_token(self, *, create=True):
        """The HTTP bearer token (None when the credential store is unavailable or, with ``create=False``, not yet created)."""
        creds = self.ctx.credentials
        if not creds.available:
            return None
        token = creds.get(TOKEN_CREDENTIAL)
        if token is None and create:
            token = secrets.token_urlsafe(32)
            creds.set(TOKEN_CREDENTIAL, token, actor="system")
        return token

    def rotate_token(self, request_id=None):
        creds = self.ctx.credentials
        if not creds.available:
            raise FeatureUnavailable("mcp.http", "secure credential store unavailable")
        creds.set(TOKEN_CREDENTIAL, secrets.token_urlsafe(32), actor="user", request_id=request_id)
        self.ctx.audit.record("credential", "mcp.token.rotate", actor="user", target=TOKEN_CREDENTIAL, request_id=request_id)
        return self.connection()

    def connection(self):
        ctx = self.ctx
        python, script, root = self.python_exe(), self.script_path(), self.repo_root()
        port = ctx.settings.get(S_HTTP_PORT)
        url = f"http://127.0.0.1:{port}/mcp"
        token = self.http_token()
        if ctx.credentials.available:
            reason = None
        else:
            reason = "secure credential store unavailable"
        env = {"SENTINEL_PORT": str(ctx.config.port)}
        return {
            "python": python, "script": script, "root": root, "sentinel_port": ctx.config.port,
            "stdio": {"command": python, "args": [script], "cwd": root, "env": {**env, "SENTINEL_MCP_CLIENT": "<client-name>"}},
            "http": {"enabled": bool(ctx.settings.get(S_HTTP_ENABLED)), "port": port, "url": url, "token": token,
                     "token_set": token is not None, "reason": reason},
            "snippets": self._snippets(python, script, root, env, url, token)}

    @staticmethod
    def _snippets(python, script, root, env, url, token):
        bearer = f"Bearer {token or 'YOUR_SENTINEL_MCP_TOKEN'}"
        token_text = token or "YOUR_SENTINEL_MCP_TOKEN"

        def stdio_entry(client, extra=None):
            return {"type": "stdio", "command": python, "args": [script], "cwd": root,
                    "env": {**env, "SENTINEL_MCP_CLIENT": CLIENT_NAMES[client]}, **(extra or {})}

        def js(entry):
            return json.dumps({"mcpServers": {"sentinel": entry}}, indent=2, ensure_ascii=False)

        http_entry = {"type": "http", "url": url, "headers": {"Authorization": bearer}}
        claude_env = " ".join(f"--env {k}={v}" for k, v in {**env, "SENTINEL_MCP_CLIENT": "claude-code"}.items())
        toml_env = ", ".join(f"{k} = {json.dumps(v)}" for k, v in {**env, "SENTINEL_MCP_CLIENT": "codex"}.items())
        http_note = "HTTP needs the bearer token and the HTTP transport switched on above. stdio needs no token."
        return {
            "omp": [
                {"label": "stdio (recommended)", "language": "json", "text": js(stdio_entry("omp")),
                 "target": ".omp/mcp.json in your project, or ~/.omp/agent/mcp.json for all projects",
                 "note": "stdio needs no token."},
                {"label": "HTTP", "language": "json", "text": js(http_entry),
                 "target": ".omp/mcp.json in your project, or ~/.omp/agent/mcp.json for all projects", "note": http_note}],
            "claude_code": [
                {"label": "stdio command", "language": "shell", "target": "run once in a terminal",
                 "text": f"claude mcp add --transport stdio {claude_env} sentinel -- {_quote(python)} {_quote(script)}",
                 "note": "stdio needs no token."},
                {"label": "HTTP command", "language": "shell", "target": "run once in a terminal", "note": http_note,
                 "text": f'claude mcp add --transport http sentinel {url} --header "Authorization: {bearer}"'},
                {"label": ".mcp.json (stdio)", "language": "json", "text": js(stdio_entry("claude_code")),
                 "target": ".mcp.json in your project", "note": "stdio needs no token."},
                {"label": ".mcp.json (HTTP)", "language": "json", "text": js(http_entry),
                 "target": ".mcp.json in your project", "note": http_note}],
            "codex": [
                {"label": "stdio", "language": "toml", "target": "~/.codex/config.toml", "note": "stdio needs no token.",
                 "text": f"[mcp_servers.sentinel]\ncommand = {json.dumps(python)}\nargs = [{json.dumps(script)}]\nenv = {{ {toml_env} }}\n"},
                {"label": "HTTP", "language": "toml", "target": "~/.codex/config.toml",
                 "note": f'{http_note} Export the token first, for example in PowerShell: $env:SENTINEL_MCP_TOKEN = "{token_text}"',
                 "text": f'[mcp_servers.sentinel_http]\nurl = "{url}"\nbearer_token_env_var = "SENTINEL_MCP_TOKEN"\n'}],
            "generic": [
                {"label": "stdio", "language": "json", "text": js(stdio_entry("generic")), "target": "your client's MCP config",
                 "note": "stdio needs no token."},
                {"label": "HTTP", "language": "json", "text": js(http_entry), "target": "your client's MCP config",
                 "note": http_note}]}

    # -- self-test job

    def run_test(self, job):
        fn = getattr(job.app.legacy, "mcp_selftest", None)
        if fn is None:
            raise FeatureUnavailable("mcp.test", "needs the running Sentinel server")
        params = job.params
        job.stage("starting a test MCP client", None)
        result = fn(tool=params.get("tool") or "get_system_status", args=params.get("args") or {})
        job.stage("done", 1.0)
        return result
