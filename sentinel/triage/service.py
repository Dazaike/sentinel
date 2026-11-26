"""Triage service: settings, persistence of hits and file rows, queries. The two jobs live in search.py and folder.py."""
import time

from sentinel.foundation.errors import ValidationFailed
from sentinel.foundation.util import dumps, iso, loads, new_id

from .common import default_locations

MIB = 1024 * 1024
SETTINGS = {
    "triage.search_max_hits": ({"type": "integer", "minimum": 10, "maximum": 2000}, 300,
                               "Most hits one search keeps (at most 100 per source)."),
    "triage.search_max_entries": ({"type": "integer", "minimum": 1000, "maximum": 500000}, 60000,
                                  "Most file system entries (files and folders) one search visits, shared across its locations."),
    "triage.search_max_seconds": ({"type": "integer", "minimum": 10, "maximum": 900}, 120,
                                  "Time limit for the file system part of a search."),
    "triage.folder_max_seconds": ({"type": "integer", "minimum": 30, "maximum": 3000}, 900,
                                  "Time limit for registering and analysing files in a folder scan; files not reached are only listed."),
    "triage.folder_max_analyzed": ({"type": "integer", "minimum": 0, "maximum": 500}, 200,
                                   "Most executables one folder scan analyses statically; the rest are hashed and listed."),
    "triage.folder_max_file_bytes": ({"type": "integer", "minimum": MIB, "maximum": 512 * MIB}, 64 * MIB,
                                     "Largest file a folder scan hashes or analyses; bigger files are only listed."),
}
SEARCH_JOB, FOLDER_JOB = "triage.search", "triage.folder"
HIT_COLS = "id, seq, source, kind, title, detail, matched, score, severity, target, artifact_id, created_at"


class TriageService:
    def __init__(self, ctx):
        self.ctx = ctx
        self.monotonic = time.monotonic  # test seam for the time limits
        self.locations = default_locations  # test seam: the well-known places searched when no folder is given
        from .folder import FolderRunner
        from .search import SearchRunner
        self.search = SearchRunner(self)
        self.folder = FolderRunner(self)

    def setting(self, key):
        return self.ctx.settings.get(key)

    # -- investigations

    def investigation(self, iid, target_type):
        inv = self.ctx.investigations.get(iid)
        if inv["target"]["type"] != target_type:
            raise ValidationFailed(f"this investigation is not a {target_type} investigation", [
                {"path": "$.investigation_id", "code": "wrong_type", "message": f"expected a {target_type} investigation"}])
        record = ((inv.get("snapshot") or {}).get("data") or {}).get("record") or {}
        return inv, record

    def latest_job(self, iid, job_type):
        items, _ = self.ctx.jobs.list(type=job_type, investigation_id=iid, limit=1)
        return items[0] if items else None

    def submit(self, inv, request_id=None):
        """Queue the job matching the investigation's target type."""
        t = inv["target"]["type"]
        if t == "search":
            timeout = self.setting("triage.search_max_seconds") + 120
            return self.ctx.jobs.submit(SEARCH_JOB, {"investigation_id": inv["id"]}, investigation_id=inv["id"],
                                        timeout_s=timeout, request_id=request_id)
        if t == "folder":
            timeout = self.setting("triage.folder_max_seconds") + 600
            return self.ctx.jobs.submit(FOLDER_JOB, {"investigation_id": inv["id"]}, investigation_id=inv["id"],
                                        timeout_s=timeout, request_id=request_id)
        raise ValidationFailed("only search and folder investigations can be run", [
            {"path": "$.investigation_id", "code": "wrong_type", "message": "expected a search or folder investigation"}])

    # -- hits

    def store_hits(self, iid, job_id, hits):
        """Insert hits (dicts from the search job); returns them with ``id`` set."""
        now = iso(self.ctx.clock.now())
        out = []
        rows = []
        for h in hits:
            hid = new_id("hit")
            out.append({**h, "id": hid})
            rows.append((hid, iid, job_id, h["seq"], h["source"], h["kind"], h["title"], h["detail"], dumps(h["matched"]), h["score"],
                         h.get("severity"), dumps({"target": h["target"], "file_path": h.get("file_path")}),
                         h.get("artifact_id"), now))
        if rows:
            with self.ctx.db.transaction() as conn:
                conn.executemany("INSERT INTO triage_hits(id, investigation_id, job_id, seq, source, kind, title, detail, matched,"
                                 " score, severity, target, artifact_id, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        return out

    @staticmethod
    def _hit_out(r):
        t = loads(r["target"], {})
        return {"id": r["id"], "source": r["source"], "kind": r["kind"], "title": r["title"], "detail": r["detail"],
                "matched": loads(r["matched"], []), "score": r["score"], "severity": r["severity"],
                "target": t.get("target"), "file_path": t.get("file_path"), "artifact_id": r["artifact_id"],
                "created_at": r["created_at"]}

    def hits(self, iid, *, source=None, job_id=None, limit=50, offset=0):
        """Hits of the latest search run (or ``job_id``), best first, with per-source counts."""
        job = self.ctx.jobs.get(job_id, include_result=False) if job_id else self.latest_job(iid, SEARCH_JOB)
        if not job:
            return [], 0, {}, None
        where, params = "investigation_id = ? AND job_id = ?", [iid, job["id"]]
        counts = {r["source"]: r["n"] for r in self.ctx.db.query(
            f"SELECT source, COUNT(*) AS n FROM triage_hits WHERE {where} GROUP BY source", params)}
        if source:
            where += " AND source = ?"
            params.append(source)
        total = self.ctx.db.scalar(f"SELECT COUNT(*) FROM triage_hits WHERE {where}", params)
        rows = self.ctx.db.query(f"SELECT {HIT_COLS} FROM triage_hits WHERE {where} ORDER BY score DESC, seq LIMIT ? OFFSET ?",
                                 [*params, limit, offset])
        return [self._hit_out(r) for r in rows], total, counts, job

    # -- folder files

    # sort key -> (ascending, descending) ORDER BY; the default direction is the first listed in FILE_DEFAULT_ORDER
    FILE_SORTS = {"score": ("score, size, path", "score DESC, size DESC, path"),
                  "path": ("rel_path", "rel_path DESC"),
                  "size": ("size, path", "size DESC, path"),
                  "kind": ("kind, score DESC, path", "kind DESC, score DESC, path"),
                  "name": ("name COLLATE NOCASE, path", "name COLLATE NOCASE DESC, path")}
    FILE_DEFAULT_ORDER = {"score": "desc", "size": "desc"}

    @staticmethod
    def _file_out(r):
        return {"id": r["id"], "path": r["path"], "rel_path": r["rel_path"], "name": r["name"], "kind": r["kind"], "size": r["size"],
                "modified": r["mtime"], "sha256": r["sha256"], "artifact_id": r["artifact_id"], "status": r["status"],
                "score": r["score"], "band": r["band"], "factors": loads(r["factors"], []), "analysis": loads(r["analysis"]),
                "note": r["note"], "evidence_id": r["evidence_id"]}

    def files(self, iid, *, sort="score", order=None, kind=None, band=None, job_id=None, limit=50, offset=0):
        job = self.ctx.jobs.get(job_id, include_result=False) if job_id else self.latest_job(iid, FOLDER_JOB)
        if not job:
            return [], 0, {}, None
        where, params = "investigation_id = ? AND job_id = ?", [iid, job["id"]]
        by_band = {r["band"]: r["n"] for r in self.ctx.db.query(
            f"SELECT band, COUNT(*) AS n FROM triage_files WHERE {where} GROUP BY band", params)}
        for col, val in (("kind", kind), ("band", band)):
            if val:
                where += f" AND {col} = ?"
                params.append(val)
        total = self.ctx.db.scalar(f"SELECT COUNT(*) FROM triage_files WHERE {where}", params)
        direction = order or self.FILE_DEFAULT_ORDER.get(sort, "asc")
        clause = self.FILE_SORTS[sort][1 if direction == "desc" else 0]
        rows = self.ctx.db.query(f"SELECT * FROM triage_files WHERE {where} ORDER BY {clause} LIMIT ? OFFSET ?", [*params, limit, offset])
        return [self._file_out(r) for r in rows], total, by_band, job

    def store_file(self, iid, job_id, seq, row):
        fid = new_id("fil")
        self.ctx.db.execute(
            "INSERT INTO triage_files(id, investigation_id, job_id, seq, path, rel_path, name, kind, size, mtime, sha256, artifact_id,"
            " status, score, band, factors, analysis, note, evidence_id, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (fid, iid, job_id, seq, row["path"], row["rel_path"], row["name"], row["kind"], row["size"], row.get("mtime"),
             row.get("sha256"), row.get("artifact_id"), row["status"], row["score"], row["band"], dumps(row["factors"]),
             dumps(row["analysis"]) if row.get("analysis") is not None else None, row.get("note"), None,
             iso(self.ctx.clock.now())))
        return fid

    def update_file(self, fid, row):
        self.ctx.db.execute(
            "UPDATE triage_files SET sha256 = ?, artifact_id = ?, status = ?, score = ?, band = ?, factors = ?, analysis = ?, note = ?"
            " WHERE id = ?",
            (row.get("sha256"), row.get("artifact_id"), row["status"], row["score"], row["band"], dumps(row["factors"]),
             dumps(row["analysis"]) if row.get("analysis") is not None else None, row.get("note"), fid))

    def set_file_evidence(self, fid, evidence_id):
        self.ctx.db.execute("UPDATE triage_files SET evidence_id = ? WHERE id = ?", (evidence_id, fid))
