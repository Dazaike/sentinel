"""Immutable evidence, observations and generic analyses repositories."""
import re

from .errors import Conflict, NotFound, ValidationFailed
from .util import SCHEMA_VERSION, canonical_json, digest, dumps, iso, loads, new_id

TRUST_CLASSES = ("machine_observation", "external_claim", "model_interpretation", "user_assertion")
KIND_RE = re.compile(r"^[a-z]+(\.[a-z_]+)+$")
MAX_EVIDENCE_BYTES = 1024 * 1024


def process_identity(pid, created_at):
    """Runtime identity of a process: PID alone is reused by Windows, PID + creation time is not."""
    if pid is None or not created_at:
        return None
    return f"proc:{int(pid)}:{created_at}"


class EvidenceRepo:
    def __init__(self, db, clock):
        self.db, self.clock = db, clock

    def add(self, *, kind, source, trust_class, data, investigation_id=None, observed_at=None, limitations=(),
            provenance=None, supersedes=None):
        """Insert one immutable evidence row. ``digest = sha256(canonical JSON of data)``.

        ``supersedes`` must name an existing, not-yet-superseded row of the same investigation.
        """
        if not isinstance(kind, str) or not KIND_RE.match(kind):
            raise ValidationFailed("invalid evidence kind", [{"path": "$.kind", "code": "pattern", "message": "e.g. observation.process"}])
        if trust_class not in TRUST_CLASSES:
            raise ValidationFailed("invalid trust_class", [{"path": "$.trust_class", "code": "enum", "message": "unknown trust class"}])
        if len(canonical_json(data)) > MAX_EVIDENCE_BYTES:
            raise ValidationFailed("evidence too large", [{"path": "$.data", "code": "max_size", "message": "at most 1 MiB"}])
        eid, now = new_id("ev"), iso(self.clock.now())
        with self.db.transaction() as conn:
            if supersedes:
                old = conn.execute("SELECT investigation_id FROM evidence WHERE id = ?", (supersedes,)).fetchone()
                if not old:
                    raise NotFound("superseded evidence")
                if old[0] != investigation_id:
                    raise Conflict("superseding evidence must belong to the same investigation")
                if conn.execute("SELECT 1 FROM evidence WHERE supersedes = ?", (supersedes,)).fetchone():
                    raise Conflict("evidence was already superseded", {"evidence_id": supersedes})
            conn.execute("INSERT INTO evidence(id, schema_version, investigation_id, kind, source, trust_class, observed_at, data,"
                         " limitations, provenance, digest, supersedes, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                         (eid, SCHEMA_VERSION, investigation_id, kind, source, trust_class, observed_at, dumps(data),
                          dumps(list(limitations)), dumps(provenance or {}), digest(data), supersedes, now))
        return self.get(eid)

    def get(self, eid):
        row = self.db.query_one("SELECT e.*, (SELECT s.id FROM evidence s WHERE s.supersedes = e.id) AS superseded_by "
                                "FROM evidence e WHERE e.id = ?", (eid,))
        if not row:
            raise NotFound("evidence")
        return self._out(row)

    def list(self, *, investigation_id=None, kind=None, include_superseded=True, limit=50, offset=0):
        where, params = [], []
        if investigation_id is not None:
            where.append("e.investigation_id = ?")
            params.append(investigation_id)
        if kind:
            where.append("e.kind = ?")
            params.append(kind)
        if not include_superseded:
            where.append("NOT EXISTS (SELECT 1 FROM evidence s WHERE s.supersedes = e.id)")
        w = (" WHERE " + " AND ".join(where)) if where else ""
        total = self.db.scalar(f"SELECT COUNT(*) FROM evidence e{w}", params)
        rows = self.db.query("SELECT e.*, (SELECT s.id FROM evidence s WHERE s.supersedes = e.id) AS superseded_by "
                             f"FROM evidence e{w} ORDER BY e.created_at, e.id LIMIT ? OFFSET ?", [*params, limit, offset])
        return [self._out(r) for r in rows], total

    def bundle_digest(self, investigation_id):
        """Digest over the current (non-superseded) evidence of an investigation: sha256 of canonical
        ``[[id, digest], ...]`` sorted by id. Use as ``Analysis.evidence_digest`` and in cache keys."""
        rows = self.db.query("SELECT id, digest FROM evidence e WHERE investigation_id = ? AND NOT EXISTS "
                             "(SELECT 1 FROM evidence s WHERE s.supersedes = e.id) ORDER BY id", (investigation_id,))
        return digest([[r["id"], r["digest"]] for r in rows])

    @staticmethod
    def _out(r):
        return {"schema_version": r["schema_version"], "id": r["id"], "investigation_id": r["investigation_id"],
                "kind": r["kind"], "source": r["source"], "trust_class": r["trust_class"], "observed_at": r["observed_at"],
                "data": loads(r["data"]), "limitations": loads(r["limitations"], []), "provenance": loads(r["provenance"], {}),
                "digest": r["digest"], "supersedes": r["supersedes"], "superseded_by": r.get("superseded_by"),
                "created_at": r["created_at"]}


class ObservationRepo:
    def __init__(self, db, clock):
        self.db, self.clock = db, clock

    def record(self, *, target_kind, source, context, observed_at, pid=None, process_created_at=None, artifact_id=None, missing=()):
        oid = new_id("obs")
        self.db.execute("INSERT INTO observations(id, schema_version, target_kind, artifact_id, pid, process_created_at, observed_at,"
                        " source, context, missing, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        (oid, SCHEMA_VERSION, target_kind, artifact_id, pid, process_created_at, observed_at, source,
                         dumps(context), dumps(sorted(set(missing))), iso(self.clock.now())))
        return self.get(oid)

    def get(self, oid):
        r = self.db.query_one("SELECT * FROM observations WHERE id = ?", (oid,))
        if not r:
            raise NotFound("observation")
        return {"schema_version": r["schema_version"], "id": r["id"], "target_kind": r["target_kind"], "artifact_id": r["artifact_id"],
                "process_identity": process_identity(r["pid"], r["process_created_at"]),
                "pid": r["pid"], "process_created_at": r["process_created_at"], "observed_at": r["observed_at"],
                "source": r["source"], "context": loads(r["context"], {}), "missing": loads(r["missing"], []),
                "created_at": r["created_at"]}


class AnalysisRepo:
    """Generic analysis records (AI, static, deep, sandbox...). Insert-only."""

    def __init__(self, db, clock):
        self.db, self.clock = db, clock

    def create(self, *, kind, tool, investigation_id=None, artifact_id=None, evidence_digest=None, tool_version=None,
               model=None, config_digest=None, status="completed", result=None, limitations=(), provenance=None, job_id=None):
        if not isinstance(kind, str) or not KIND_RE.match(kind):
            raise ValidationFailed("invalid analysis kind", [{"path": "$.kind", "code": "pattern", "message": "e.g. ai.explain"}])
        aid = new_id("an")
        self.db.execute("INSERT INTO analyses(id, schema_version, kind, investigation_id, artifact_id, evidence_digest, tool, tool_version,"
                        " model, config_digest, status, result, limitations, provenance, job_id, created_at)"
                        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (aid, SCHEMA_VERSION, kind, investigation_id, artifact_id, evidence_digest, tool, tool_version, model,
                         config_digest, status, dumps(result) if result is not None else None, dumps(list(limitations)),
                         dumps(provenance or {}), job_id, iso(self.clock.now())))
        return self.get(aid)

    def get(self, aid):
        r = self.db.query_one("SELECT * FROM analyses WHERE id = ?", (aid,))
        if not r:
            raise NotFound("analysis")
        return self._out(r)

    def list(self, *, investigation_id=None, artifact_id=None, kind=None, limit=50, offset=0):
        where, params = [], []
        for col, val in (("investigation_id", investigation_id), ("artifact_id", artifact_id), ("kind", kind)):
            if val is not None:
                where.append(f"{col} = ?")
                params.append(val)
        w = (" WHERE " + " AND ".join(where)) if where else ""
        total = self.db.scalar(f"SELECT COUNT(*) FROM analyses{w}", params)
        rows = self.db.query(f"SELECT * FROM analyses{w} ORDER BY created_at DESC, id LIMIT ? OFFSET ?", [*params, limit, offset])
        return [self._out(r) for r in rows], total

    @staticmethod
    def _out(r):
        return {"schema_version": r["schema_version"], "id": r["id"], "kind": r["kind"], "investigation_id": r["investigation_id"],
                "artifact_id": r["artifact_id"], "evidence_digest": r["evidence_digest"], "tool": r["tool"],
                "tool_version": r["tool_version"], "model": r["model"], "config_digest": r["config_digest"], "status": r["status"],
                "result": loads(r["result"]), "limitations": loads(r["limitations"], []), "provenance": loads(r["provenance"], {}),
                "job_id": r["job_id"], "created_at": r["created_at"]}
