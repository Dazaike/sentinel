"""Short-lived, single-use approvals bound to session, action, exact target digest, config revision, scope,
destination and budget. Issued only by the HTTP approvals route; consumed atomically by feature endpoints."""
from datetime import timedelta

from .errors import ApiError, ApprovalInvalid, FeatureUnavailable, NotFound
from .policy import MAX_TTL_S, Binding
from .schema import ensure
from .util import SCHEMA_VERSION, digest, dumps, iso, loads, new_id

ISSUE_ROUTE = "approvals.create"


class ApprovalService:
    def __init__(self, db, clock, audit, policy, settings, session_digest):
        self.db, self.clock, self.audit, self.policy, self.settings = db, clock, audit, policy, settings
        self.session_digest = session_digest
        self.ctx = None  # AppContext, set by the composition root; passed to binders

    def _binding(self, spec, target, params):
        if spec.binder is None:
            raise FeatureUnavailable(spec.name, "no approval binder is registered (feature not installed)")
        if spec.params_schema is not None:
            ensure(params, spec.params_schema, "invalid action params")
        b = spec.binder(self.ctx, target, params)
        if not isinstance(b, Binding):
            raise TypeError(f"binder for {spec.name} must return policy.Binding")
        binding = {"v": 1, "action": spec.name, "target_digest": b.target_digest,
                   "config_revision": self.settings.revision() if b.config_revision is None else b.config_revision,
                   "scope": b.scope, "destination": b.destination, "budget": b.budget, "session": self.session_digest}
        return binding, b

    def issue(self, request, *, action, target, params):
        """Only the ``POST /api/v1/approvals`` route may call this (``request.route_name == "approvals.create"``
        with ``confirm: true``). Job code and model output have no Request and therefore cannot issue approvals."""
        if getattr(request, "route_name", None) != ISSUE_ROUTE or (request.body or {}).get("confirm") is not True:
            raise PermissionError("approvals are issued only by the approvals route with confirm: true")
        spec = self.policy.ensure_enabled(action)
        if not spec.requires_approval:
            raise ApiError("conflict", f"action {action} does not require an approval")
        binding, b = self._binding(spec, target, params)
        now = self.clock.now()
        ttl = min(spec.ttl_s, MAX_TTL_S)
        row = {"id": new_id("apv"), "action": action, "binding_digest": digest(binding), "scope": b.scope,
               "created_at": iso(now), "expires_at": iso(now + timedelta(seconds=ttl))}
        public_binding = {k: v for k, v in binding.items() if k != "session"}
        self.db.execute("INSERT INTO approvals(id, schema_version, action, session_digest, binding_digest, binding, preview, scope,"
                        " created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (row["id"], SCHEMA_VERSION, action, self.session_digest, row["binding_digest"], dumps(public_binding),
                         dumps(b.preview), b.scope, row["created_at"], row["expires_at"]))
        self.audit.record("approval", "approval.issue", actor="user", target=row["id"], request_id=request.request_id,
                          details={"action": action, "scope": b.scope, "destination": b.destination,
                                   "config_revision": binding["config_revision"], "expires_at": row["expires_at"]})
        return self.get(row["id"])

    def consume(self, approval_id, *, action, target, params, request_id=None):
        """Recompute the binding from the current state and consume the approval in one atomic UPDATE.

        Raises ``approval_invalid`` (details.reason: not_found, wrong_action, wrong_session, consumed, expired,
        changed, stale, wrong_scope, binding_mismatch, action_disabled) or the binder's own error (e.g.
        ``artifact_changed``); in every failure case the approval stays unconsumed.
        """
        try:
            spec = self.policy.ensure_enabled(action)
        except FeatureUnavailable:
            self._reject(approval_id, action, "action_disabled", request_id)
        if not isinstance(approval_id, str) or not approval_id:
            self._reject(approval_id, action, "not_found", request_id)
        binding, _ = self._binding(spec, target, params)
        bd = digest(binding)
        now = iso(self.clock.now())
        cur = self.db.execute(
            "UPDATE approvals SET consumed_at = ?, consumed_request_id = ? WHERE id = ? AND action = ? AND session_digest = ?"
            " AND binding_digest = ? AND consumed_at IS NULL AND expires_at > ?",
            (now, request_id, approval_id, action, self.session_digest, bd, now))
        if cur.rowcount == 1:
            self.audit.record("approval", "approval.consume", target=approval_id, request_id=request_id,
                              details={"action": action, "scope": binding["scope"]})
            return self.get(approval_id)
        self._reject(approval_id, action, self._why(approval_id, action, binding, now), request_id)

    def _why(self, approval_id, action, binding, now):
        row = self.db.query_one("SELECT * FROM approvals WHERE id = ?", (approval_id,))
        if not row:
            return "not_found"
        if row["action"] != action:
            return "wrong_action"
        if row["session_digest"] != self.session_digest:
            return "wrong_session"
        if row["consumed_at"] is not None:
            return "consumed"
        if row["expires_at"] <= now:
            return "expired"
        old = loads(row["binding"], {})
        if old.get("target_digest") != binding["target_digest"]:
            return "changed"
        if old.get("config_revision") != binding["config_revision"]:
            return "stale"
        if old.get("scope") != binding["scope"]:
            return "wrong_scope"
        return "binding_mismatch"

    def _reject(self, approval_id, action, reason, request_id):
        self.audit.record("approval", "approval.reject", outcome="rejected", target=str(approval_id)[:64], request_id=request_id,
                          details={"action": action, "reason": reason})
        raise ApprovalInvalid(reason)

    def get(self, approval_id):
        """An approval of the current session (approvals are per run, like ``list``); other sessions' are not_found."""
        r = self.db.query_one("SELECT * FROM approvals WHERE id = ? AND session_digest = ?", (approval_id, self.session_digest))
        if not r:
            raise NotFound("approval")
        return self._out(r)

    def list(self, *, limit=50, offset=0):
        total = self.db.scalar("SELECT COUNT(*) FROM approvals WHERE session_digest = ?", (self.session_digest,))
        rows = self.db.query("SELECT * FROM approvals WHERE session_digest = ? ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                             (self.session_digest, limit, offset))
        return [self._out(r) for r in rows], total

    def _out(self, r):
        now = iso(self.clock.now())
        status = "consumed" if r["consumed_at"] else ("expired" if r["expires_at"] <= now else "active")
        return {"schema_version": r["schema_version"], "id": r["id"], "action": r["action"], "status": status,
                "binding_digest": r["binding_digest"], "binding": loads(r["binding"], {}), "preview": loads(r["preview"], {}),
                "scope": r["scope"], "created_at": r["created_at"], "expires_at": r["expires_at"], "consumed_at": r["consumed_at"]}
