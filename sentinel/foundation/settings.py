"""Typed settings with a single monotonically increasing revision (bound into approvals as ``config_revision``)."""
from .errors import ApiError, NotFound
from .schema import check_schema, ensure
from .util import dumps, iso, loads


class SettingsStore:
    """Only registered keys can be read or written; each key has a JSON schema and a default.

    Every successful ``set`` increments the global revision by exactly one inside the same transaction.
    """

    def __init__(self, db, clock, audit):
        self.db, self.clock, self.audit = db, clock, audit
        self._defs = {}  # key -> {"schema", "default", "description", "owner"}

    def register(self, key, *, schema, default, description="", owner="foundation"):
        if key in self._defs:
            raise ValueError(f"setting {key!r} already registered")
        check_schema(schema)
        ensure(default, schema, f"default for {key} is invalid")
        self._defs[key] = {"schema": schema, "default": default, "description": description, "owner": owner}

    def definitions(self):
        return dict(self._defs)

    def get(self, key):
        if key not in self._defs:
            raise KeyError(key)
        row = self.db.query_one("SELECT value FROM settings WHERE key = ?", (key,))
        return loads(row["value"]) if row else self._defs[key]["default"]

    def revision(self):
        return self.db.scalar("SELECT revision FROM settings_revision WHERE id = 1")

    def all(self):
        stored = {r["key"]: r for r in self.db.query("SELECT key, value, revision, updated_at FROM settings")}
        items = []
        for key, d in sorted(self._defs.items()):
            r = stored.get(key)
            items.append({"key": key, "value": loads(r["value"]) if r else d["default"], "default": d["default"],
                          "description": d["description"], "owner": d["owner"],
                          "revision": r["revision"] if r else 0, "updated_at": r["updated_at"] if r else None})
        return items

    def set(self, key, value, *, expected_revision=None, actor="user", request_id=None):
        """Validate and store. ``expected_revision`` (global) gives optimistic concurrency. Returns the new revision."""
        if key not in self._defs:
            raise NotFound(f"setting {key}")
        ensure(value, self._defs[key]["schema"], f"invalid value for {key}")
        with self.db.transaction() as conn:
            rev = conn.execute("SELECT revision FROM settings_revision WHERE id = 1").fetchone()[0]
            if expected_revision is not None and expected_revision != rev:
                raise ApiError("conflict", "settings changed since they were read",
                               details={"expected_revision": expected_revision, "revision": rev})
            rev += 1
            conn.execute("UPDATE settings_revision SET revision = ? WHERE id = 1", (rev,))
            conn.execute("INSERT INTO settings(key, value, revision, updated_at) VALUES (?,?,?,?) "
                         "ON CONFLICT(key) DO UPDATE SET value=excluded.value, revision=excluded.revision, updated_at=excluded.updated_at",
                         (key, dumps(value), rev, iso(self.clock.now())))
            self.audit.record("settings", "settings.set", actor=actor, target=key, request_id=request_id,
                              details={"key": key, "revision": rev})
        return rev
