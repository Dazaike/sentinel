"""Append-only audit log (SQLite triggers forbid UPDATE/DELETE). Details are redacted before they are written."""
from .util import dumps, iso, loads, new_id

CATEGORIES = ("approval", "rules", "outbound", "job", "execution", "settings", "artifact", "credential", "investigation", "system")


class AuditLog:
    def __init__(self, db, clock, redactor):
        self.db, self.clock, self.redactor = db, clock, redactor

    def record(self, category, action, *, outcome="ok", actor="system", target=None, details=None, request_id=None):
        """Append one event. ``details`` is redacted (secret-named keys, command-line secrets, identities)."""
        if category not in CATEGORIES:
            raise ValueError(f"unknown audit category {category!r}")
        safe, _ = self.redactor.redact(details or {})
        target_s = self.redactor.text(str(target))[0][:500] if target is not None else None
        aid = new_id("aud")
        self.db.execute(
            "INSERT INTO audit(id, at, category, action, outcome, actor, request_id, target, details) VALUES (?,?,?,?,?,?,?,?,?)",
            (aid, iso(self.clock.now()), category, action, outcome, actor, request_id, target_s, dumps(safe)))
        return aid

    def list(self, *, category=None, action=None, limit=50, offset=0):
        where, params = [], []
        if category:
            where.append("category = ?")
            params.append(category)
        if action:
            where.append("action = ?")
            params.append(action)
        w = (" WHERE " + " AND ".join(where)) if where else ""
        total = self.db.scalar(f"SELECT COUNT(*) FROM audit{w}", params)
        rows = self.db.query(f"SELECT * FROM audit{w} ORDER BY seq DESC LIMIT ? OFFSET ?", [*params, limit, offset])
        return [self._out(r) for r in rows], total

    @staticmethod
    def _out(r):
        return {"schema_version": 1, "id": r["id"], "seq": r["seq"], "at": r["at"], "category": r["category"],
                "action": r["action"], "outcome": r["outcome"], "actor": r["actor"], "request_id": r["request_id"],
                "target": r["target"], "details": loads(r["details"], {})}
