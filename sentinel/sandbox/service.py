"""Sandbox sessions: fail-closed preflight, persisted state machine, approval binders, scoped stop, telemetry
collection, reports, restart reconciliation, approved cleanup and approved setup steps.

Execution is refused before any backend call unless the LIVE readiness gate passes: the backend's readiness steps (installed,
engine running, dedicated box read back and matching the locked-down settings), the user's shared-kernel acknowledgement
and the foundation action ``sandbox.start``. The gate is recomputed at preflight, session creation, approval and start.
Every state change is an atomic compare-and-set on ``sandbox_sessions.state`` plus an append-only row in
``sandbox_transitions``.
"""
import logging
import threading
import time
from datetime import timedelta

from sentinel.foundation.errors import ApiError, ArtifactChanged, Conflict, FeatureUnavailable, NotFound, ValidationFailed
from sentinel.foundation.policy import Binding
from sentinel.foundation.util import SCHEMA_VERSION, digest, dumps, iso, loads, new_id

from . import safety
from .backends import BACKEND_CHECKS, CHECK_STATUSES, BackendError, production_backends
from .report import build as build_report
from .telemetry import CATEGORIES, MAX_EVENTS_PER_COLLECT, normalize

log = logging.getLogger("sentinel.sandbox")

POLICY_VERSION = 1
PREFLIGHT_TTL_S = 600
MIN_DURATION_S, MAX_DURATION_S = 10, 600
APPROVAL_TTL_S = 300
TIMEOUT_BEHAVIORS = ("stop_session",)
STATES = ("prepared", "awaiting_approval", "starting", "running", "stopping", "stopped", "timed_out", "failed",
          "interrupted", "cleanup_pending", "cleaned", "blocked")
ACTIVE = ("starting", "running", "stopping")
CLEANABLE = ("stopped", "timed_out", "failed", "interrupted", "blocked")
FINAL = ("stopped", "timed_out", "failed", "interrupted", "blocked", "cleaned")
TRANSITIONS = {
    None: {"prepared", "blocked", "failed"},
    "prepared": {"awaiting_approval", "blocked", "stopped", "failed"},
    "awaiting_approval": {"starting", "blocked", "stopped"},
    "starting": {"running", "failed", "interrupted"},
    "running": {"stopping", "interrupted"},
    "stopping": {"stopped", "timed_out", "interrupted"},
    "stopped": {"cleanup_pending"}, "timed_out": {"cleanup_pending"}, "failed": {"cleanup_pending"},
    "interrupted": {"cleanup_pending"}, "blocked": {"cleanup_pending"},
    "cleanup_pending": {"cleaned", "failed"},
    "cleaned": set(),
}
PREFLIGHT_CHECKS = ("backend_health", "dedicated_session", "artifact_identity", "network_denial", "host_secrets_isolation",
                    "least_privilege", "host_mappings", "resource_limits", "collector_readiness", "execution_gate")
SESSION_ID = r"^sbx_[0-9a-f]{28}$"
TARGET_SCHEMA = {"type": "object", "required": ["session_id"], "additionalProperties": False,
                 "properties": {"session_id": {"type": "string", "pattern": SESSION_ID}}}
START_PARAMS_SCHEMA = {"type": "object", "required": ["duration_s", "timeout_behavior"], "additionalProperties": False,
                       "properties": {"duration_s": {"type": "integer", "minimum": MIN_DURATION_S, "maximum": MAX_DURATION_S},
                                      "timeout_behavior": {"type": "string", "enum": list(TIMEOUT_BEHAVIORS)}}}
CLEANUP_PARAMS_SCHEMA = {"type": "object", "required": ["preserve_events"], "additionalProperties": False,
                         "properties": {"preserve_events": {"type": "boolean"}}}
MAX_GAPS_IN_REPORT = 200
ID = r"^[a-z_]{1,40}$"
SETUP_STEPS = ("start_services", "prepare_box")
SETUP_TARGET_SCHEMA = {"type": "object", "required": ["backend_id", "step"], "additionalProperties": False,
                       "properties": {"backend_id": {"type": "string", "pattern": ID},
                                      "step": {"type": "string", "enum": list(SETUP_STEPS)}}}
SETUP_PARAMS_SCHEMA = {"type": "object", "additionalProperties": False, "properties": {}}


def _session_id(target):
    from sentinel.foundation.schema import ensure
    ensure(target if isinstance(target, dict) else None, TARGET_SCHEMA, "invalid approval target")
    return target["session_id"]


class SandboxService:
    def __init__(self, ctx, backends=None):
        self.ctx, self.db, self.clock = ctx, ctx.db, ctx.clock
        self.backends = {b.id: b for b in (production_backends(data_dir=ctx.config.data_dir) if backends is None else backends)}
        self._lock = threading.RLock()
        self._gate_cache = {}
        self.watchdog_interval_s = 1.0  # None disables the timeout watchdog thread (timeouts are then enforced on reads)
        self._wd, self._wd_lock, self._shutdown = None, threading.Lock(), threading.Event()

    # ------------------------------------------------------------------ gates and backends

    def backend(self, bid):
        b = self.backends.get(bid)
        if b is None:
            raise NotFound("sandbox backend")
        return b

    def acknowledged(self):
        return self.ctx.settings.get(safety.ACK_SETTING) is True

    def gate(self, b, *, fresh=False):
        """Live readiness of ``b``: ``{"ready", "reason", "fix", "steps"}``. ``fresh`` drops every cached read first.

        A slow backend's readiness steps are reused for a few seconds; the acknowledgement and the action policy are
        always evaluated now."""
        if b is None:
            return {"ready": False, "reason": "the session's backend is not available", "fix": None, "steps": []}
        ttl = float(getattr(b, "readiness_cache_s", 0) or 0)
        ack = self.acknowledged()
        hit = self._gate_cache.get(b.id)
        if ttl and not fresh and hit and hit[1] == ack and time.monotonic() - hit[0] < ttl:
            steps = [dict(s) for s in hit[2]]
        else:
            if fresh:
                b.invalidate()
            try:
                steps = safety.readiness_steps(b, acknowledged=ack)
            except Exception as e:  # noqa: BLE001 - a broken readiness check blocks, it never crashes the route
                log.warning("sandbox backend %s readiness failed: %s", b.id, type(e).__name__)
                steps = [safety.step("readiness", "Readiness check", "fail", f"the readiness check failed ({type(e).__name__})")]
            if ttl:
                self._gate_cache[b.id] = (time.monotonic(), ack, [dict(s) for s in steps])
        spec = self.ctx.policy.get("sandbox.start")
        if spec.locked or not spec.enabled:
            steps.append(safety.step("policy", "Running is allowed", "fail",
                                     spec.reason or "the sandbox.start action is disabled by policy"))
        blocker = safety.first_blocker(steps)
        return {"ready": blocker is None, "reason": blocker["detail"] if blocker else None,
                "fix": blocker["fix"] if blocker else None, "steps": steps}

    def execution_reason(self, b, *, fresh=False):
        """Why ``b`` may not execute now (None = allowed)."""
        return self.gate(b, fresh=fresh)["reason"]

    def execution_available(self):
        return any(self.gate(b)["ready"] for b in self.backends.values())

    def _config(self, b):
        return {"policy_version": POLICY_VERSION, "backend": b.id, "network": safety.NETWORK_POLICY,
                "backend_config": b.config_snapshot()}

    def backends_view(self):
        items = []
        for b in self.backends.values():
            try:
                info = b.inspect()
            except Exception as e:  # noqa: BLE001 - detection must never take the route down
                log.warning("sandbox backend %s inspection failed: %s", b.id, type(e).__name__)
                info = {"installed": False, "version": None, "limitations": [], "details": {},
                        "checks": [{"id": "inspect", "status": "unknown", "detail": f"detection failed ({type(e).__name__})"}]}
            g = self.gate(b)
            supported = getattr(type(b), "supports_execution", False) is True
            failing = [s["id"] for s in g["steps"] if s["status"] != "pass"]
            status = ("unavailable" if not info["installed"] else "not_supported" if not supported
                      else "ready" if g["ready"] else "disabled" if failing == ["policy"] else "needs_setup")
            items.append({"id": b.id, "name": b.name, "installed": bool(info["installed"]), "version": info["version"],
                          "status": status, "execution_enabled": g["ready"], "execution_blocker": g["reason"],
                          "execution_fix": g["fix"], "readiness": {"ready": g["ready"], "steps": g["steps"]},
                          "isolation_model": b.isolation_model, "production": bool(b.production),
                          "network_policy": safety.NETWORK_POLICY, "coverage": b.coverage(),
                          "checks": info["checks"], "details": info.get("details") or {},
                          "limitations": info["limitations"]})
        return {"items": items, "page": {"limit": len(items), "offset": 0, "total": len(items)}}

    def status_view(self):
        rows = self.db.query("SELECT state, COUNT(*) AS n FROM sandbox_sessions GROUP BY state")
        by_state = {s: 0 for s in STATES}
        by_state.update({r["state"]: r["n"] for r in rows})
        gates = {b.id: self.gate(b) for b in self.backends.values()}
        available = any(g["ready"] for g in gates.values())
        primary = next((b for b in self.backends.values() if getattr(type(b), "supports_execution", False) is True), None)
        pg = gates[primary.id] if primary else None
        blocked = next((g for g in gates.values() if not g["ready"]), None)
        return {"schema_version": SCHEMA_VERSION,
                "execution": {"available": available, "reason": "" if available else (blocked["reason"] if blocked else ""),
                              "fix": None if available or not blocked else blocked["fix"]},
                "setup": None if primary is None else {"backend_id": primary.id, "name": primary.name, "ready": pg["ready"],
                                                       "steps": pg["steps"], "setup_steps": list(primary.setup_steps)},
                "network_policy": safety.NETWORK_POLICY,
                "simulated_internet": {"available": False, "reason": safety.SIMULATED_INTERNET_REASON},
                "public_internet": {"available": False, "reason": "No public internet mode exists in this release."},
                "limitations": list(safety.LIMITATIONS),
                "limits": {"min_duration_s": MIN_DURATION_S, "max_duration_s": MAX_DURATION_S,
                           "preflight_ttl_s": PREFLIGHT_TTL_S, "timeout_behaviors": list(TIMEOUT_BEHAVIORS)},
                "backends": sorted(self.backends),
                "sessions": {"by_state": by_state, "active": sum(by_state[s] for s in ACTIVE),
                             "unreconciled": self._unreconciled()}}

    # ------------------------------------------------------------------ preflight

    def _evaluate(self, b, artifact_id, *, fresh=True):
        checks = {}
        art = self.ctx.artifacts.get(artifact_id)  # 404 for unknown artifacts
        try:
            art = self.ctx.artifacts.revalidate(artifact_id)
            checks["artifact_identity"] = ("pass", f"file re-hashed and matches registered SHA-256 {art['sha256']}", None)
        except ArtifactChanged as e:
            art = self.ctx.artifacts.get(artifact_id)
            checks["artifact_identity"] = ("fail", f"artifact no longer matches its registered identity "
                                                   f"({e.details.get('reason', 'changed')})", None)
        g = self.gate(b, fresh=fresh)  # first: it drops the backend's cached reads, the checks below reuse the fresh read
        try:
            reported = b.containment_checks(art)
            config = self._config(b)
        except Exception as e:  # noqa: BLE001 - an unhealthy backend blocks, it does not crash preflight
            reported = {"backend_health": ("fail", f"backend inspection failed ({type(e).__name__})")}
            config = {"policy_version": POLICY_VERSION, "backend": b.id, "network": safety.NETWORK_POLICY,
                      "backend_config": {"error": type(e).__name__}}
        for cid in BACKEND_CHECKS:
            v = reported.get(cid) if isinstance(reported, dict) else None
            if isinstance(v, (tuple, list)) and len(v) in (2, 3) and v[0] in CHECK_STATUSES:
                checks[cid] = (v[0], str(v[1])[:500], v[2] if len(v) == 3 else None)
            else:
                checks[cid] = ("unknown", "the backend did not report this check; unknown blocks start", None)
        checks["execution_gate"] = (("pass", "every readiness step passed: " + ", ".join(s["id"] for s in g["steps"]) if g["steps"]
                                     else "the backend reports no readiness steps", None) if g["ready"]
                                    else ("fail", g["reason"], g["fix"]))
        out = [{"id": c, "status": checks[c][0], "detail": checks[c][1], "critical": True, "fix": checks[c][2]}
               for c in PREFLIGHT_CHECKS]
        blockers = [f"{c['id']}: {c['detail']}" for c in out if c["status"] != "pass"]
        return {"artifact": art, "checks": out, "result": "blocked" if blockers else "ready", "blockers": blockers,
                "config": config, "config_digest": digest(config), "artifact_ok": checks["artifact_identity"][0] == "pass"}

    def create_preflight(self, backend_id, artifact_id, *, actor="user", request_id=None):
        b = self.backend(backend_id)
        ev = self._evaluate(b, artifact_id)
        now = self.clock.now()
        pid = new_id("sbp")
        self.db.execute(
            "INSERT INTO sandbox_preflights(id, schema_version, backend_id, artifact_id, artifact_sha256, config_digest, config,"
            " checks, result, blockers, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (pid, SCHEMA_VERSION, b.id, artifact_id, ev["artifact"]["sha256"], ev["config_digest"], dumps(ev["config"]),
             dumps(ev["checks"]), ev["result"], dumps(ev["blockers"]), iso(now), iso(now + timedelta(seconds=PREFLIGHT_TTL_S))))
        self.ctx.audit.record("execution", "sandbox.preflight", outcome=ev["result"], actor=actor, target=pid, request_id=request_id,
                              details={"backend": b.id, "artifact_id": artifact_id, "sha256": ev["artifact"]["sha256"],
                                       "blockers": len(ev["blockers"])})
        return self.get_preflight(pid)

    def get_preflight(self, pid):
        r = self.db.query_one("SELECT * FROM sandbox_preflights WHERE id = ?", (pid,))
        if not r:
            raise NotFound("preflight")
        return {"schema_version": r["schema_version"], "id": r["id"], "backend_id": r["backend_id"],
                "artifact_id": r["artifact_id"], "artifact_sha256": r["artifact_sha256"], "config_digest": r["config_digest"],
                "checks": loads(r["checks"], []), "result": r["result"], "blockers": loads(r["blockers"], []),
                "created_at": r["created_at"], "expires_at": r["expires_at"],
                "limitations": ["Every check is critical: fail or unknown blocks start. Checks never change settings to pass.",
                                "A ready preflight does not authorize execution; start needs a separate sandbox.start approval "
                                "and re-runs every check."]}

    # ------------------------------------------------------------------ sessions: storage

    def _row(self, sid):
        r = self.db.query_one("SELECT * FROM sandbox_sessions WHERE id = ?", (sid,))
        if not r:
            raise NotFound("sandbox session")
        return r

    def _transition(self, sid, frm, to, reason, actor, **fields):
        if to not in TRANSITIONS.get(frm, set()):
            raise Conflict(f"invalid session transition {frm} -> {to}", details={"reason": "invalid_transition"})
        now = iso(self.clock.now())
        cols = {"state": to, "state_reason": reason, "updated_at": now, **fields}
        sets = ", ".join(f"{k} = ?" for k in cols)
        with self.db.transaction() as conn:
            cur = conn.execute(f"UPDATE sandbox_sessions SET {sets} WHERE id = ? AND state = ?", (*cols.values(), sid, frm))
            if cur.rowcount != 1:
                raise Conflict("session state changed concurrently; reload and retry", details={"reason": "state_changed"})
            conn.execute("INSERT INTO sandbox_transitions(session_id, from_state, to_state, reason, actor, at) VALUES (?,?,?,?,?,?)",
                         (sid, frm, to, reason, actor, now))
        self.ctx.audit.record("execution", f"sandbox.session.{to}", actor=actor, target=sid, details={"from": frm, "reason": reason})

    def _unreconciled(self):
        return [r["id"] for r in self.db.query(
            "SELECT id FROM sandbox_sessions WHERE state = 'interrupted' AND reconciled_at IS NULL ORDER BY created_at LIMIT 50")]

    def _out(self, r, *, transitions=False):
        b = self.backends.get(r["backend_id"])
        reason = self.execution_reason(b)
        counts = self.db.query_one(
            "SELECT (SELECT COUNT(*) FROM sandbox_events WHERE session_id = ?) AS events,"
            " (SELECT COUNT(*) FROM sandbox_gaps WHERE session_id = ?) AS gaps", (r["id"], r["id"]))
        rep = self.db.query_one("SELECT id, evidence_id FROM sandbox_reports WHERE session_id = ?", (r["id"],))
        limitations = [f"Network policy is '{r['network']}'; there is no public or simulated internet mode.",
                       "Stop and timeout affect only this session's dedicated sandbox instance, never other processes."]
        if reason:
            limitations.insert(0, f"Execution unavailable: {reason}")
        if b is not None and b.isolation_model == "shared_kernel":
            limitations.append(safety.SHARED_KERNEL_NOTICE)
        out = {"schema_version": r["schema_version"], "id": r["id"], "state": r["state"], "state_reason": r["state_reason"],
               "backend_id": r["backend_id"], "preflight_id": r["preflight_id"], "artifact_id": r["artifact_id"],
               "artifact_sha256": r["artifact_sha256"], "config_digest": r["config_digest"],
               "investigation_id": r["investigation_id"], "duration_s": r["duration_s"],
               "timeout_behavior": r["timeout_behavior"], "network": r["network"], "blockers": loads(r["blockers"], []),
               "created_at": r["created_at"], "updated_at": r["updated_at"], "started_at": r["started_at"],
               "deadline_at": r["deadline_at"], "ended_at": r["ended_at"], "reconciled_at": r["reconciled_at"],
               "requires_reconciliation": r["state"] == "interrupted" and r["reconciled_at"] is None,
               "execution_enabled": reason is None, "telemetry": {"events": counts["events"], "gaps": counts["gaps"]},
               "report_id": rep["id"] if rep else None, "report_evidence_id": rep["evidence_id"] if rep else None,
               "limitations": limitations}
        if transitions:
            out["transitions"] = [{"from": t["from_state"], "to": t["to_state"], "reason": t["reason"], "actor": t["actor"],
                                   "at": t["at"]} for t in self.db.query(
                "SELECT * FROM sandbox_transitions WHERE session_id = ? ORDER BY seq", (r["id"],))]
        return out

    def get(self, sid):
        self.enforce_timeouts()
        return self._out(self._row(sid), transitions=True)

    def list(self, *, state=None, limit=50, offset=0):
        self.enforce_timeouts()
        where, params = ("WHERE state = ?", [state]) if state else ("", [])
        total = self.db.scalar(f"SELECT COUNT(*) FROM sandbox_sessions {where}", params)
        rows = self.db.query(f"SELECT * FROM sandbox_sessions {where} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                             [*params, limit, offset])
        return [self._out(r) for r in rows], total

    # ------------------------------------------------------------------ sessions: lifecycle

    def create_session(self, preflight_id, duration_s, *, timeout_behavior="stop_session", investigation_id=None,
                       actor="user", request_id=None):
        if (not isinstance(duration_s, int) or isinstance(duration_s, bool) or not MIN_DURATION_S <= duration_s <= MAX_DURATION_S
                or timeout_behavior not in TIMEOUT_BEHAVIORS):
            raise ValidationFailed("invalid session parameters", [{"path": "$.duration_s", "code": "range",
                                                                  "message": f"must be {MIN_DURATION_S}-{MAX_DURATION_S}"}])
        with self._lock:
            pf = self.db.query_one("SELECT * FROM sandbox_preflights WHERE id = ?", (preflight_id,))
            if not pf:
                raise NotFound("preflight")
            used = self.db.scalar("SELECT id FROM sandbox_sessions WHERE preflight_id = ?", (preflight_id,))
            if used:
                raise Conflict("this preflight already belongs to a session; run a new preflight",
                               details={"reason": "preflight_used", "session_id": used})
            if pf["expires_at"] <= iso(self.clock.now()):
                raise Conflict("preflight expired; run a new preflight", details={"reason": "preflight_expired"})
            if investigation_id:
                self.ctx.investigations.get(investigation_id, with_snapshot=False)
            b = self.backend(pf["backend_id"])
            sid = new_id("sbx")
            state, reason, blockers, ref = "blocked", "preflight_blocked", loads(pf["blockers"], []), None
            if pf["result"] == "ready":
                ev = self._evaluate(b, pf["artifact_id"])
                if ev["config_digest"] != pf["config_digest"]:
                    reason, blockers = "config_changed", ["sandbox configuration changed since preflight"]
                elif ev["result"] != "ready":
                    blockers = ev["blockers"]
                    reason = "artifact_changed" if not ev["artifact_ok"] else "preflight_blocked"
                else:
                    spec = {"session_id": sid, "duration_s": duration_s, "timeout_behavior": timeout_behavior,
                            "network": safety.NETWORK_POLICY, "artifact_sha256": pf["artifact_sha256"]}
                    try:
                        ref = b.prepare(spec)
                        state, reason = "prepared", "dedicated instance prepared"
                    except Exception as e:  # noqa: BLE001
                        state, reason = "failed", f"prepare failed ({type(e).__name__})"
            now = iso(self.clock.now())
            with self.db.transaction() as conn:
                conn.execute(
                    "INSERT INTO sandbox_sessions(id, schema_version, preflight_id, backend_id, artifact_id, artifact_sha256,"
                    " config_digest, investigation_id, duration_s, timeout_behavior, network, state, state_reason, blockers,"
                    " sandbox_ref, created_at, updated_at, ended_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (sid, SCHEMA_VERSION, preflight_id, b.id, pf["artifact_id"], pf["artifact_sha256"], pf["config_digest"],
                     investigation_id, duration_s, timeout_behavior, safety.NETWORK_POLICY, state, reason, dumps(blockers),
                     dumps(ref) if ref is not None else None, now, now, now if state != "prepared" else None))
                conn.execute("INSERT INTO sandbox_transitions(session_id, from_state, to_state, reason, actor, at) VALUES (?,?,?,?,?,?)",
                             (sid, None, state, reason, actor, now))
            self.ctx.audit.record("execution", f"sandbox.session.{state}", actor=actor, target=sid, request_id=request_id,
                                  details={"backend": b.id, "sha256": pf["artifact_sha256"], "reason": reason})
            if state == "prepared":
                self._transition(sid, "prepared", "awaiting_approval", "sandbox.start approval required", actor)
            return self._out(self._row(sid), transitions=True)

    def _block(self, sid, frm, reason, blockers, actor):
        self._transition(sid, frm, "blocked", reason, actor, blockers=dumps(blockers), ended_at=iso(self.clock.now()))

    def start(self, sid, approval_id, *, actor="user", request_id=None):
        with self._lock:
            self.enforce_timeouts()
            s = self._row(sid)
            b = self.backends.get(s["backend_id"])
            reason = self.execution_reason(b, fresh=True)  # live: re-read engine, box and settings right now
            if reason:  # fail closed before approvals, preflight or any backend call
                self.ctx.audit.record("execution", "sandbox.start", outcome="rejected", actor=actor, target=sid,
                                      request_id=request_id, details={"reason": "execution_unavailable"})
                raise FeatureUnavailable("sandbox.execution", reason)
            pending = self._unreconciled()
            if pending:
                raise Conflict("interrupted sessions must be reconciled or cleaned up before any new start",
                               details={"reason": "unreconciled_sessions", "sessions": pending})
            self._single_instance_guard(b, sid)
            if s["state"] != "awaiting_approval":
                raise Conflict(f"session is {s['state']}; only a session awaiting approval can start",
                               details={"reason": "invalid_state", "state": s["state"]})
            if not approval_id:
                raise ApiError("approval_required", "starting a session needs a sandbox.start approval (POST /api/v1/approvals)",
                               details={"action": "sandbox.start"})
            ev = self._evaluate(b, s["artifact_id"], fresh=False)  # the gate above just refreshed every cached read
            if not ev["artifact_ok"]:
                self._block(sid, "awaiting_approval", "artifact_changed", ev["blockers"], actor)
                raise ArtifactChanged(s["artifact_id"], "changed_since_preflight")
            if ev["config_digest"] != s["config_digest"]:
                self._block(sid, "awaiting_approval", "config_changed", ["sandbox configuration changed since preflight"], actor)
                raise Conflict("sandbox configuration changed since preflight; the session is blocked",
                               details={"reason": "config_changed"})
            if ev["result"] != "ready":
                self._block(sid, "awaiting_approval", "preflight_blocked", ev["blockers"], actor)
                raise Conflict("preflight checks no longer pass; the session is blocked",
                               details={"reason": "preflight_blocked", "blockers": ev["blockers"]})
            self.ctx.approvals.consume(approval_id, action="sandbox.start", target={"session_id": sid},
                                       params={"duration_s": s["duration_s"], "timeout_behavior": s["timeout_behavior"]},
                                       request_id=request_id)
            self._transition(sid, "awaiting_approval", "starting", "approved start", actor)
            ref = loads(s["sandbox_ref"])
            aid = s["artifact_id"]
            try:
                b.start(ref, ev["artifact"], self._spec(s), lambda max_bytes: self.ctx.artifacts.read_verified(aid, max_bytes))
            except Exception as e:  # noqa: BLE001
                note = self._stop_quietly(b, ref)
                why = self._why(e)
                self._transition(sid, "starting", "failed", f"start failed ({why}); {note}", actor,
                                 ended_at=iso(self.clock.now()))
                raise ApiError("upstream_error", "the sandbox backend failed to start the session", status=502,
                               details={"reason": "start_failed", "why": why}) from None
            now = self.clock.now()
            self._transition(sid, "starting", "running", "started inside the dedicated instance", actor, started_at=iso(now),
                             deadline_at=iso(now + timedelta(seconds=s["duration_s"])))
        self._ensure_watchdog()
        return self.get(sid)

    @staticmethod
    def _spec(s):
        return {"session_id": s["id"], "duration_s": s["duration_s"], "timeout_behavior": s["timeout_behavior"],
                "network": s["network"], "artifact_sha256": s["artifact_sha256"]}

    @staticmethod
    def _why(e):
        """Plain-language cause for a backend failure: the message of a ``BackendError``, else just the error type."""
        return str(e)[:300] if isinstance(e, BackendError) else type(e).__name__

    def _single_instance_guard(self, b, sid):
        if getattr(b, "single_instance", False):
            other = self.db.scalar("SELECT id FROM sandbox_sessions WHERE backend_id = ? AND id != ? AND state IN "
                                   "('starting', 'running', 'stopping') LIMIT 1", (b.id, sid))
            if other:
                raise Conflict("another session is using the sandbox box; stop it first",
                               details={"reason": "session_active", "session_id": other})

    @staticmethod
    def _stop_quietly(b, ref):
        if ref is None:
            return "no instance to stop"
        try:
            b.stop(ref)
            return "dedicated instance stopped"
        except Exception as e:  # noqa: BLE001
            return f"stop of dedicated instance not confirmed ({SandboxService._why(e)})"

    def collect_running(self):
        """Poll the collector of every running session (watchdog tick): short-lived programs and files need frequent polls."""
        for r in self.db.query("SELECT id FROM sandbox_sessions WHERE state = 'running'"):
            with self._lock:
                s = self._row(r["id"])
                if s["state"] == "running":
                    self._collect(s)

    # ------------------------------------------------------------------ setup steps (user click + sandbox.setup approval)

    def _setup_backend(self, target):
        from sentinel.foundation.schema import ensure
        ensure(target if isinstance(target, dict) else None, SETUP_TARGET_SCHEMA, "invalid approval target")
        b = self.backend(target["backend_id"])
        if target["step"] not in b.setup_steps:
            raise FeatureUnavailable("sandbox.setup", f"{b.name} has no '{target['step']}' setup step")
        return b, target["step"]

    def _setup_guard(self, b, step):
        if step == "prepare_box" and self.db.scalar("SELECT COUNT(*) FROM sandbox_sessions WHERE backend_id = ? AND state IN "
                                                    "('starting', 'running', 'stopping')", (b.id,)):
            raise Conflict("a session is running in the box; stop it before changing the box", details={"reason": "session_active"})

    def bind_setup(self, ctx, target, params):
        b, step = self._setup_backend(target)
        self._setup_guard(b, step)
        preview = b.setup_preview(step)
        bound = {"backend_id": b.id, "step": step, "preview": preview}
        return Binding(target_digest=digest(bound), scope=f"sandbox_setup:{b.id}", destination=f"sandbox_backend:{b.id}",
                       preview={**bound, "backend_name": b.name,
                                "warning": "Nothing from your files runs during setup. Only the listed changes are made."})

    def setup(self, backend_id, step, approval_id, *, actor="user", request_id=None):
        """Run one approved setup step. HTTP 200 with ``setup.ok`` false and a plain message when the step could not complete."""
        with self._lock:
            target = {"backend_id": backend_id, "step": step}
            b, step = self._setup_backend(target)
            if not approval_id:
                raise ApiError("approval_required", "this setup step needs a sandbox.setup approval (POST /api/v1/approvals)",
                               details={"action": "sandbox.setup"})
            self._setup_guard(b, step)
            self.ctx.approvals.consume(approval_id, action="sandbox.setup", target=target, params={}, request_id=request_id)
            try:
                res = b.setup(step)
            except Exception as e:  # noqa: BLE001
                res = {"ok": False, "needs_admin": False, "message": self._why(e) if isinstance(e, BackendError)
                       else f"the setup step failed ({type(e).__name__})"}
            self._gate_cache.pop(b.id, None)
            b.invalidate()
            self.ctx.audit.record("execution", f"sandbox.setup.{step}", outcome="ok" if res["ok"] else "failed", actor=actor,
                                  target=b.id, request_id=request_id,
                                  details={"step": step, "needs_admin": bool(res.get("needs_admin"))})
            return {"schema_version": SCHEMA_VERSION,
                    "setup": {"backend_id": b.id, "step": step, "ok": bool(res["ok"]), "message": str(res["message"])[:600],
                              "needs_admin": bool(res.get("needs_admin"))},
                    "status": self.status_view()}

    def stop(self, sid, *, actor="user", cause="user_request", request_id=None):
        """Stop this session's dedicated instance (tracked ``sandbox_ref`` from the database, never caller input)."""
        with self._lock:
            s = self._row(sid)
            st = s["state"]
            if st in ("prepared", "awaiting_approval"):
                self._transition(sid, st, "stopped", "stopped before start; nothing ran", actor, ended_at=iso(self.clock.now()))
                return self._out(self._row(sid), transitions=True)
            if st not in ("running", "stopping"):
                raise Conflict(f"session is {st}; only a running session can be stopped",
                               details={"reason": "invalid_state", "state": st})
            b = self.backends.get(s["backend_id"])
            if b is None:
                raise FeatureUnavailable("sandbox.execution", "the session's backend is not available")
            if st == "running":
                self._transition(sid, "running", "stopping", cause, actor)
            else:
                cause = "timeout" if (s["state_reason"] or "").startswith("timeout") else cause
            self._collect(self._row(sid))
            try:
                b.stop(loads(s["sandbox_ref"]))
            except Exception as e:  # noqa: BLE001 - stay in 'stopping': never claim a stop that was not confirmed
                self.db.execute("UPDATE sandbox_sessions SET state_reason = ?, updated_at = ? WHERE id = ? AND state = 'stopping'",
                                (f"{cause}; stop not confirmed ({self._why(e)})", iso(self.clock.now()), sid))
                self.ctx.audit.record("execution", "sandbox.stop", outcome="failed", actor=actor, target=sid,
                                      request_id=request_id, details={"cause": cause, "error": type(e).__name__})
                raise ApiError("upstream_error", "the backend could not confirm that the dedicated session stopped; retry stop",
                               status=502, details={"reason": "stop_unconfirmed", "why": self._why(e)}) from None
            self._collect(self._row(sid))
            final = "timed_out" if cause == "timeout" else "stopped"
            self._transition(sid, "stopping", final, cause, actor, ended_at=iso(self.clock.now()))
            return self._out(self._row(sid), transitions=True)

    def enforce_timeouts(self, actor="timeout"):
        """Stop every running session whose approved duration elapsed (approved timeout behavior: stop_session)."""
        now = iso(self.clock.now())
        due = self.db.query("SELECT id FROM sandbox_sessions WHERE state IN ('running', 'stopping') AND deadline_at <= ?", (now,))
        n = 0
        for r in due:
            with self._lock:
                try:
                    self.stop(r["id"], actor=actor, cause="timeout")
                    n += 1
                except ApiError as e:
                    log.warning("sandbox timeout stop of %s failed: %s", r["id"], e.code)
        return n

    def reconcile_startup(self):
        """Called from ``init``: every session that was starting/running/stopping becomes ``interrupted``. Never resumed."""
        for r in self.db.query("SELECT id, state FROM sandbox_sessions WHERE state IN ('starting', 'running', 'stopping')"):
            try:
                self._transition(r["id"], r["state"], "interrupted",
                                 f"server restarted while the session was {r['state']}; it is never resumed", "system",
                                 ended_at=iso(self.clock.now()))
            except Conflict:
                pass

    def reconcile(self, sid, *, actor="user", request_id=None):
        """Acknowledge an interrupted session once its backend confirms the dedicated instance no longer exists."""
        with self._lock:
            s = self._row(sid)
            if s["state"] != "interrupted" or s["reconciled_at"]:
                raise Conflict("only an unreconciled interrupted session can be reconciled",
                               details={"reason": "invalid_state", "state": s["state"]})
            ref = loads(s["sandbox_ref"])
            b = self.backends.get(s["backend_id"])
            present = "absent" if ref is None else ("unknown" if b is None else self._status(b, ref))
            if present != "absent":
                raise Conflict("the dedicated instance may still exist; use an approved cleanup instead",
                               details={"reason": "instance_may_exist", "instance_status": present})
            now = iso(self.clock.now())
            self.db.execute("UPDATE sandbox_sessions SET reconciled_at = ?, updated_at = ? WHERE id = ? AND state = 'interrupted'",
                            (now, now, sid))
            self.ctx.audit.record("execution", "sandbox.session.reconciled", actor=actor, target=sid, request_id=request_id)
            return self._out(self._row(sid), transitions=True)

    @staticmethod
    def _status(b, ref):
        try:
            v = b.status(ref)
        except Exception:  # noqa: BLE001
            return "unknown"
        return v if v in ("prepared", "running", "stopped", "absent") else "unknown"

    def cleanup(self, sid, approval_id, *, preserve_events=True, actor="user", request_id=None):
        with self._lock:
            s = self._row(sid)
            st = s["state"]
            if st not in CLEANABLE:
                raise Conflict(f"session is {st}; stop it before cleanup" if st in ACTIVE else f"session is {st}",
                               details={"reason": "invalid_state", "state": st})
            b0 = self.backends.get(s["backend_id"])
            if b0 is not None and s["sandbox_ref"]:
                self._single_instance_guard(b0, sid)
            if not approval_id:
                raise ApiError("approval_required", "cleanup needs a sandbox.cleanup approval (POST /api/v1/approvals)",
                               details={"action": "sandbox.cleanup"})
            self.ctx.approvals.consume(approval_id, action="sandbox.cleanup", target={"session_id": sid},
                                       params={"preserve_events": bool(preserve_events)}, request_id=request_id)
            self._finalize_report(s)  # evidence is preserved before anything is removed
            self._transition(sid, st, "cleanup_pending", "approved cleanup", actor, preserve_events=int(bool(preserve_events)))
            ref = loads(s["sandbox_ref"])
            b = self.backends.get(s["backend_id"])
            try:
                if ref is not None:
                    if b is None:
                        raise RuntimeError("backend unavailable")
                    if self._status(b, ref) in ("running", "unknown"):
                        b.stop(ref)
                    b.cleanup(ref, bool(preserve_events))
            except Exception as e:  # noqa: BLE001
                why = self._why(e)
                self._transition(sid, "cleanup_pending", "failed", f"cleanup failed ({why})", actor)
                raise ApiError("upstream_error", "the backend could not clean up the dedicated instance", status=502,
                               details={"reason": "cleanup_failed", "why": why}) from None
            if not preserve_events:
                self.db.execute("DELETE FROM sandbox_events WHERE session_id = ?", (sid,))
            now = iso(self.clock.now())
            self._transition(sid, "cleanup_pending", "cleaned", "dedicated instance removed" if ref else "nothing was created",
                             actor, reconciled_at=s["reconciled_at"] or (now if st == "interrupted" else None))
            return self._out(self._row(sid), transitions=True)

    # ------------------------------------------------------------------ approval binders

    def bind_start(self, ctx, target, params):
        sid = _session_id(target)
        s = self._row(sid)
        b = self.backends.get(s["backend_id"])
        reason = self.execution_reason(b, fresh=True)
        if reason:
            raise FeatureUnavailable("sandbox.execution", reason)
        if s["state"] != "awaiting_approval":
            raise Conflict(f"session is {s['state']}; only a session awaiting approval can be approved",
                           details={"reason": "invalid_state"})
        if params["duration_s"] != s["duration_s"] or params["timeout_behavior"] != s["timeout_behavior"]:
            raise ValidationFailed("approval parameters must equal the session's duration and timeout behavior",
                                   [{"path": "$.params", "code": "mismatch", "message": "does not match the session"}])
        art = ctx.artifacts.revalidate(s["artifact_id"])
        if art["sha256"] != s["artifact_sha256"]:
            raise ArtifactChanged(s["artifact_id"], "content_changed")
        if digest(self._config(b)) != s["config_digest"]:
            raise Conflict("sandbox configuration changed since preflight", details={"reason": "config_changed"})
        bound = {"session_id": sid, "artifact_sha256": s["artifact_sha256"], "backend_id": b.id,
                 "config_digest": s["config_digest"], "duration_s": s["duration_s"],
                 "timeout_behavior": s["timeout_behavior"], "network": s["network"]}
        return Binding(target_digest=digest(bound), scope=f"sandbox_session:{sid}", destination=f"sandbox_backend:{b.id}",
                       budget={"duration_s": s["duration_s"], "timeout_behavior": s["timeout_behavior"]},
                       preview={**bound, "artifact_name": art["display_name"], "backend_name": b.name,
                                "timeout": f"the dedicated session is stopped after {s['duration_s']} s",
                                "warning": "This runs the sample inside the sandbox. Network stays off. Stop affects only "
                                           "this session."})

    def bind_cleanup(self, ctx, target, params):
        sid = _session_id(target)
        s = self._row(sid)
        if s["state"] not in CLEANABLE:
            raise Conflict(f"session is {s['state']}; only a stopped, timed-out, failed, interrupted or blocked session can be "
                           "cleaned up", details={"reason": "invalid_state"})
        bound = {"session_id": sid, "backend_id": s["backend_id"], "state": s["state"],
                 "instance": digest(loads(s["sandbox_ref"])), "preserve_events": params["preserve_events"]}
        return Binding(target_digest=digest(bound), scope=f"sandbox_session:{sid}", destination=f"sandbox_backend:{s['backend_id']}",
                       preview={**bound, "effect": "removes only this session's dedicated sandbox instance; the report and "
                                                   "its evidence are kept" + ("" if params["preserve_events"] else
                                                                              "; raw events are deleted")})

    # ------------------------------------------------------------------ telemetry

    def _gap(self, sid, category, reason, detail, *, lost=None, frm=None, to=None):
        now = iso(self.clock.now())
        last = self.db.query_one("SELECT * FROM sandbox_gaps WHERE session_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1", (sid,))
        if last and lost is None and last["category"] == category and last["reason"] == reason and last["lost_count"] is None:
            self.db.execute("UPDATE sandbox_gaps SET to_at = ? WHERE id = ?", (now, last["id"]))  # coalesce repeated outages
            return
        self.db.execute("INSERT INTO sandbox_gaps(id, session_id, category, reason, detail, lost_count, from_at, to_at, created_at)"
                        " VALUES (?,?,?,?,?,?,?,?,?)",
                        (new_id("sbg"), sid, category, reason, str(detail)[:500], lost, frm or now, to or now, now))

    def _collect(self, s):
        sid, ref = s["id"], loads(s["sandbox_ref"])
        b = self.backends.get(s["backend_id"])
        if ref is None or b is None:
            return
        now = iso(self.clock.now())
        try:
            res = b.collect(ref, loads(s["collector_cursor"]))
        except Exception as e:  # noqa: BLE001
            self._gap(sid, "all", "collector_error", f"collector failed ({type(e).__name__})")
            return
        if not isinstance(res, dict):
            self._gap(sid, "all", "collector_error", "collector returned malformed data")
            return
        if not res.get("healthy", False):
            self._gap(sid, "all", "collector_unhealthy", res.get("reason") or "collector reported unhealthy")
        for lost in res.get("lost") or []:
            if not isinstance(lost, dict):
                continue
            cat = lost.get("category") if lost.get("category") in CATEGORIES else "all"
            cnt = lost.get("count") if isinstance(lost.get("count"), int) and not isinstance(lost.get("count"), bool) else None
            self._gap(sid, cat, "telemetry_lost", lost.get("reason") or "collector reported lost events", lost=cnt,
                      frm=lost.get("from") if isinstance(lost.get("from"), str) else None,
                      to=lost.get("to") if isinstance(lost.get("to"), str) else None)
        raw = res.get("events") or []
        if not isinstance(raw, list):
            raw = []
        if len(raw) > MAX_EVENTS_PER_COLLECT:
            self._gap(sid, "all", "collector_overflow", f"{len(raw) - MAX_EVENTS_PER_COLLECT} event(s) dropped by Sentinel's cap",
                      lost=len(raw) - MAX_EVENTS_PER_COLLECT)
            raw = raw[:MAX_EVENTS_PER_COLLECT]
        src = getattr(b, "collector_name", b.id)
        ver = str(getattr(b, "collector_version", "unknown"))
        last_seq = s["source_seq"]
        rejected = {}
        accepted = []
        for item in raw:
            ev, why = normalize(item, collected_at=now, collector=src, collector_version=ver)
            if ev is None:
                rejected[why] = rejected.get(why, 0) + 1
                continue
            q = ev["source_seq"]
            if q is not None and last_seq is not None:
                if q <= last_seq:
                    continue  # duplicate delivery
                if q > last_seq + 1:
                    self._gap(sid, "all", "sequence_gap", f"collector sequence jumped from {last_seq} to {q}", lost=q - last_seq - 1)
            if q is not None:
                last_seq = q
            accepted.append(ev)
        if rejected:
            self._gap(sid, "all", "malformed_events", "rejected: " + ", ".join(f"{k}={v}" for k, v in sorted(rejected.items())),
                      lost=sum(rejected.values()))
        with self.db.transaction() as conn:
            seq = conn.execute("SELECT COALESCE(MAX(seq), 0) FROM sandbox_events WHERE session_id = ?", (sid,)).fetchone()[0]
            for ev in accepted:
                seq += 1
                ev = {"id": new_id("sbe"), "session_id": sid, "seq": seq, **ev}
                conn.execute("INSERT INTO sandbox_events(session_id, seq, id, kind, category, status, at, data) VALUES (?,?,?,?,?,?,?,?)",
                             (sid, seq, ev["id"], ev["kind"], ev["category"], ev["status"], ev["at"], dumps(ev)))
            conn.execute("UPDATE sandbox_sessions SET collector_cursor = ?, source_seq = ? WHERE id = ?",
                         (dumps(res.get("cursor")), last_seq, sid))

    def _gaps(self, sid, limit=None):
        sql = "SELECT * FROM sandbox_gaps WHERE session_id = ? ORDER BY created_at, rowid"
        rows = self.db.query(sql + (f" LIMIT {int(limit)}" if limit else ""), (sid,))
        return [{"id": g["id"], "category": g["category"], "reason": g["reason"], "detail": g["detail"],
                 "lost_count": g["lost_count"], "from": g["from_at"], "to": g["to_at"]} for g in rows]

    def _coverage(self, backend_id):
        b = self.backends.get(backend_id)
        cov = b.coverage() if b is not None else {}
        return {c: cov.get(c, "none") if cov.get(c) in ("observed", "partial", "none") else "none" for c in CATEGORIES}

    def events(self, sid, *, after=0, limit=200):
        self.enforce_timeouts()
        s = self._row(sid)
        if s["state"] in ("running", "stopping"):
            with self._lock:
                self._collect(self._row(sid))
        rows = self.db.query("SELECT data FROM sandbox_events WHERE session_id = ? AND seq > ? ORDER BY seq LIMIT ?",
                             (sid, after, limit))
        items = [loads(r["data"]) for r in rows]
        total = self.db.scalar("SELECT COUNT(*) FROM sandbox_events WHERE session_id = ?", (sid,))
        s = self._row(sid)
        return {"items": items, "page": {"limit": limit, "offset": 0, "total": total}, "after": after,
                "next_after": items[-1]["seq"] if items else after, "session": {"id": sid, "state": s["state"]},
                "terminal": s["state"] in FINAL, "coverage": self._coverage(s["backend_id"]), "gaps": self._gaps(sid),
                "limitations": ["Event fields originate from the sandboxed sample's environment and are untrusted data.",
                                "Categories whose coverage is not 'observed' are partially or entirely invisible."]}

    # ------------------------------------------------------------------ reports

    def _build(self, s):
        events = [loads(r["data"]) for r in self.db.query(
            "SELECT data FROM sandbox_events WHERE session_id = ? ORDER BY seq", (s["id"],))]
        try:
            art = self.ctx.artifacts.get(s["artifact_id"])
        except NotFound:
            art = None
        return build_report(self._out(s), art, events, self._gaps(s["id"], MAX_GAPS_IN_REPORT), self._coverage(s["backend_id"]),
                            generated_at=iso(self.clock.now()),
                            isolation_model=getattr(self.backends.get(s["backend_id"]), "isolation_model", None))

    def _finalize_report(self, s):
        """Store the immutable final report (and ``sandbox.report`` evidence when linked to an investigation)."""
        stored = self.db.query_one("SELECT * FROM sandbox_reports WHERE session_id = ?", (s["id"],))
        if stored:
            return stored
        rep = {"id": new_id("sbr"), "final": True, **self._build(s)}
        ev_id = None
        with self.db.transaction() as conn:
            if s["investigation_id"]:
                ev = self.ctx.evidence.add(kind="sandbox.report", source="sentinel.sandbox", trust_class="machine_observation",
                                           data=rep, investigation_id=s["investigation_id"],
                                           observed_at=s["ended_at"] or rep["generated_at"], limitations=rep["limitations"],
                                           provenance={"source": "sentinel.sandbox", "tool": s["backend_id"],
                                                       "tool_version": str(rep["schema_version"]),
                                                       "collected_at": rep["generated_at"]})
                ev_id = ev["id"]
            conn.execute("INSERT INTO sandbox_reports(id, session_id, data, digest, evidence_id, created_at) VALUES (?,?,?,?,?,?)",
                         (rep["id"], s["id"], dumps(rep), digest(rep), ev_id, rep["generated_at"]))
        return self.db.query_one("SELECT * FROM sandbox_reports WHERE session_id = ?", (s["id"],))

    def report(self, sid):
        self.enforce_timeouts()
        s = self._row(sid)
        with self._lock:
            if s["state"] in ("running", "stopping"):
                self._collect(s)
            s = self._row(sid)
            if s["state"] in FINAL or self.db.scalar("SELECT 1 FROM sandbox_reports WHERE session_id = ?", (sid,)):
                stored = self._finalize_report(s)
                rep = {**loads(stored["data"]), "evidence_id": stored["evidence_id"], "digest": stored["digest"]}
            else:
                rep = {"id": None, "final": False, **self._build(s), "evidence_id": None, "digest": None}
                rep["warnings"] = ["Provisional: the session has not ended; this report will change."] + rep["warnings"]
        return {"report": rep, "session": {"id": sid, "state": s["state"]}}

    # ------------------------------------------------------------------ watchdog

    def _ensure_watchdog(self):
        if self.watchdog_interval_s is None or self._shutdown.is_set():
            return
        with self._wd_lock:
            if self._wd is None:
                self._wd = threading.Thread(target=self._watch, name="sentinel-sandbox-watchdog", daemon=True)
                self._wd.start()

    def _watch(self):
        try:
            while not self._shutdown.wait(self.watchdog_interval_s or 1.0):
                try:
                    self.enforce_timeouts(actor="watchdog")
                    self.collect_running()
                except Exception as e:  # noqa: BLE001
                    log.warning("sandbox watchdog error: %s", type(e).__name__)
                with self._wd_lock:
                    if not self.db.scalar("SELECT COUNT(*) FROM sandbox_sessions WHERE state IN ('starting', 'running', 'stopping')"):
                        self._wd = None
                        return
        finally:
            self.db.close_thread()
            with self._wd_lock:
                if self._wd is threading.current_thread():
                    self._wd = None

    def close(self):
        """Stop the watchdog thread (does not stop sessions; restart reconciliation marks them interrupted)."""
        self._shutdown.set()
