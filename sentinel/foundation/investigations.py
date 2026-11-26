"""Investigations: a target plus an immutable ``observation.*`` evidence snapshot taken from the legacy monitor.

Rule severity (deterministic legacy rules, including excluded flags) is stored with the investigation and is
never overwritten by any AI verdict; verdicts live in analyses.
"""
import hashlib
import os
import re
import stat
from datetime import datetime, timezone

from .artifacts import FILE_ATTRIBUTE_REPARSE_POINT, check_path
from .errors import ApiError, Conflict, NotFound
from .evidence import process_identity
from .util import SCHEMA_VERSION, dumps, iso, loads, new_id

STATUSES = ("open", "in_progress", "closed")
LEVEL_LABEL = {3: "high", 2: "med", 1: "low", 0: "info", -1: "none"}
PROC_FIELDS = ("pid", "ppid", "name", "path", "cmd", "start", "sig")
CONN_FIELDS = ("pid", "proto", "la", "lp", "ra", "rp", "st", "host")
FINDING_FIELDS = ("started", "finished", "ranElevated")
REQUIRED = {"process": ("pid",), "connection": ("pid",), "finding": ("module", "key"), "artifact": ("artifact_id",),
            "search": ("query",), "folder": ("path",)}
FOLDER_DEFAULT_FILES, FOLDER_MAX_FILES, SEARCH_MAX_SCOPES = 500, 2000, 5

TARGET_SCHEMA = {
    "type": "object",
    "required": ["type"],
    "properties": {
        "type": {"enum": ["process", "connection", "finding", "artifact", "search", "folder"]},
        "pid": {"type": "integer", "minimum": 0, "maximum": 4294967295},
        "start": {"type": ["string", "null"], "maxLength": 64},
        "proto": {"enum": ["tcp", "udp"]},
        "la": {"type": "string", "maxLength": 64},
        "lp": {"type": "integer", "minimum": 0, "maximum": 65535},
        "ra": {"type": "string", "maxLength": 64},
        "rp": {"type": "integer", "minimum": 0, "maximum": 65535},
        "module": {"type": "string", "pattern": r"^[a-z0-9_]{1,40}$"},
        "key": {"type": "string", "minLength": 1, "maxLength": 1000},
        "artifact_id": {"type": "string", "pattern": r"^art_[0-9a-f]{28}$"},
        "query": {"type": "string", "minLength": 1, "maxLength": 500},
        "scopes": {"type": "array", "maxItems": SEARCH_MAX_SCOPES, "items": {"type": "string", "minLength": 1, "maxLength": 1024}},
        "path": {"type": "string", "minLength": 1, "maxLength": 1024},
        "recursive": {"type": "boolean"},
        "max_files": {"type": "integer", "minimum": 1, "maximum": FOLDER_MAX_FILES},
    },
    "additionalProperties": False,
}
CREATE_SCHEMA = {
    "type": "object",
    "required": ["target"],
    "properties": {"target": TARGET_SCHEMA, "notes": {"type": "string", "maxLength": 10000}},
    "additionalProperties": False,
}
UPDATE_SCHEMA = {
    "type": "object",
    "properties": {"status": {"enum": list(STATUSES)}, "notes": {"type": "string", "maxLength": 10000},
                   "expected_revision": {"type": "integer", "minimum": 0}},
    "additionalProperties": False,
}


def _epoch_iso(ts):
    return iso(datetime.fromtimestamp(ts, timezone.utc)) if ts else None


def _local_iso(s):
    """Legacy module timestamps are naive local time (``datetime.now().isoformat``) -> UTC ``...Z``."""
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s)
    except (TypeError, ValueError):
        return None
    return iso(dt if dt.tzinfo else dt.astimezone())


def _flags(flags):
    return [list(f) if isinstance(f, (list, tuple)) else f for f in flags or []]


def _missing(record, fields):
    return sorted(k for k in fields if record.get(k) in (None, ""))


BIDI_RE = re.compile("[\u202a-\u202e\u2066-\u2069]")  # bidi embedding/override/isolate controls


def _strip_bidi(v, counter):
    """Copy of ``v`` with bidi controls removed from every string value (so 'invoice<RLO>fdp.exe' cannot display as
    'invoiceexe.pdf'); ``counter[0]`` counts the strings changed."""
    if isinstance(v, str):
        out = BIDI_RE.sub("", v)
        counter[0] += out != v
        return out
    if isinstance(v, dict):
        return {k: _strip_bidi(x, counter) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_strip_bidi(x, counter) for x in v]
    return v


class InvestigationService:
    def __init__(self, db, clock, audit, evidence, observations, artifacts, legacy):
        self.db, self.clock, self.audit = db, clock, audit
        self.evidence, self.observations, self.artifacts, self.legacy = evidence, observations, artifacts, legacy

    # -- snapshots (each returns a dict describing the target and its evidence)

    def _snap_process(self, t):
        live = self.legacy.live_snapshot()
        matches = [p for p in live.get("procs") or [] if p.get("pid") == t.get("pid")
                   and (t.get("start") is None or p.get("start") == t["start"])]
        if not matches:
            raise NotFound("process (pid + start) in the current live snapshot")
        p = matches[0]
        ident = process_identity(p["pid"], p.get("start"))
        missing = _missing(p, PROC_FIELDS)
        return {
            "kind": "observation.process", "source": "sentinel.live", "target_kind": "process",
            "target_id": ident or f"proc:{p['pid']}:unknown-start", "label": f"{p.get('name') or '?'} (PID {p['pid']})",
            "pid": p["pid"], "process_created_at": p.get("start"), "collected_ts": live.get("ts"),
            "record": p, "missing": missing, "level": p.get("level", -1),
            "rule": {"flags": _flags(p.get("flags")), "excluded": p.get("excluded"), "excluded_flags": _flags(p.get("excludedFlags"))},
            "limitations": ["Point-in-time snapshot of the live monitor; the process may have exited or changed since collected_at.",
                            "Command line, window title and path are controlled by the process and are untrusted data."],
        }

    def _snap_connection(self, t):
        live = self.legacy.live_snapshot()
        keys = ("pid", "proto", "la", "lp", "ra", "rp")
        matches = [c for c in live.get("conns") or [] if all(t.get(k) is None or c.get(k) == t.get(k) for k in keys)]
        if not matches:
            raise NotFound("connection in the current live snapshot")
        c = matches[0]
        owner = next((p for p in live.get("procs") or [] if p.get("pid") == c.get("pid")), None)
        start = owner.get("start") if owner else None
        missing = _missing(c, CONN_FIELDS) + (["owner_process_start"] if not start else [])
        lims = ["Point-in-time snapshot of the live monitor; the connection may have closed since collected_at."]
        if len(matches) > 1:
            lims.append(f"{len(matches)} connections matched the target; the first was snapshotted.")
        return {
            "kind": "observation.connection", "source": "sentinel.live", "target_kind": "connection",
            "target_id": f"conn:{c.get('proto')}:{c.get('la')}:{c.get('lp')}->{c.get('ra')}:{c.get('rp')}:pid{c.get('pid')}",
            "label": f"{c.get('name') or '?'} {c.get('la')}:{c.get('lp')} -> {c.get('ra') or '*'}:{c.get('rp')}",
            "pid": c.get("pid"), "process_created_at": start, "collected_ts": live.get("ts"),
            "record": {**c, "owner_process": {"pid": c.get("pid"), "start": start, "process_identity": process_identity(c.get("pid"), start)}},
            "missing": sorted(missing), "level": c.get("level", -1),
            "rule": {"flags": _flags(c.get("flags")), "excluded": c.get("excluded"), "excluded_flags": _flags(c.get("excludedFlags"))},
            "limitations": lims,
        }

    @staticmethod
    def _line_context(detail, key):
        """Locate ``key`` as a line of a text module's output: its section header and up to 3 lines either side.
        Lets any line of a scan's text (flagged or not) be investigated, not only graded findings."""
        lines = (detail.get("text") or "").split("\n")
        want = key.strip()
        idx = next((i for i, l in enumerate(lines) if l.strip() == want), None)
        if idx is None:
            return None
        section = next((m.group(1) for i in range(idx, -1, -1) if (m := re.match(r"^=+ (.+?) =+$", lines[i].strip()))), None)
        return {"line": idx, "section": section, "before": [l.rstrip()[:400] for l in lines[max(0, idx - 3):idx]],
                "after": [l.rstrip()[:400] for l in lines[idx + 1:idx + 4]]}

    def _snap_finding(self, t):
        mid, key = t.get("module"), t.get("key")
        if not mid or not key:
            raise ApiError("validation_failed", "finding targets need module and key",
                           details={"errors": [{"path": "$.target", "code": "required", "message": "module and key are required"}]})
        detail = self.legacy.module_detail(mid)
        if detail is None:
            raise NotFound("module")
        rows = [r for r in ((detail.get("table") or {}).get("rows") or []) if r.get("key") == key]
        flags = [f for f in detail.get("flags") or [] if f.get("text") == key]
        line = self._line_context(detail, key)
        if not rows and not flags and not line:
            raise NotFound("finding in the module's latest result")
        level = max([r.get("level", -1) for r in rows] + [{"high": 3, "med": 2, "low": 1, "info": 0}.get(f.get("sev"), -1) for f in flags] + [-1])
        meta = {k: detail.get(k) for k in ("id", "name", "status", "started", "finished", "ranElevated", "error")}
        lims = ["Snapshot of the module's last saved result; the system may have changed since the scan finished.",
                "Finding text comes from scanned system data and is untrusted."]
        if any(r.get("excluded") for r in rows):
            lims.append("The finding is excluded by a user exclusion; its original flags are kept in excluded_flags.")
        if not rows and not flags:
            lims.append("This line is not graded by any rule: it was chosen by the user from the scan output.")
        return {
            "kind": "observation.finding", "source": f"sentinel.module:{mid}", "target_kind": "finding",
            "target_id": f"finding:{mid}:{hashlib.sha256(key.encode('utf-8')).hexdigest()[:24]}", "label": f"{mid}: {key[:120]}",
            "pid": None, "process_created_at": None, "collected_iso": _local_iso(detail.get("finished")),
            "record": {"module": meta, "key": key, "flags": flags, "rows": rows, **({"line": line} if line else {})},
            "missing": _missing(detail, FINDING_FIELDS),
            "level": level,
            "rule": {"flags": [[f.get("sev"), f.get("why")] for f in flags] + [f for r in rows for f in _flags(r.get("flags"))],
                     "excluded": next((r.get("excluded") for r in rows if r.get("excluded")), None),
                     "excluded_flags": [f for r in rows for f in _flags(r.get("excludedFlags"))]},
            "limitations": lims,
        }

    def _snap_artifact(self, t):
        if not t.get("artifact_id"):
            raise ApiError("validation_failed", "artifact targets need artifact_id",
                           details={"errors": [{"path": "$.target.artifact_id", "code": "required", "message": "is required"}]})
        art = self.artifacts.revalidate(t["artifact_id"])
        return {
            "kind": "observation.artifact", "source": "sentinel.artifacts", "target_kind": "artifact",
            "target_id": art["id"], "label": art["display_name"], "pid": None, "process_created_at": None,
            "collected_iso": art["last_verified_at"], "record": art, "missing": [], "level": -1,
            "rule": {"flags": [], "excluded": None, "excluded_flags": []}, "artifact_id": art["id"],
            "limitations": ["No deterministic legacy rule grades registered artifacts directly.",
                            "File identity is not runtime identity."],
        }

    def _local_dir(self, value, field):
        """Normalized absolute local directory (not a drive root, link, junction or UNC path) or ValidationFailed."""
        def bad(code, message):
            raise ApiError("validation_failed", message, details={"errors": [{"path": field, "code": code, "message": message}]})
        raw = value.rstrip("\\/") if len(value) > 3 else value
        try:
            p = check_path(raw)
        except ApiError as e:
            err = (e.details.get("errors") or [{}])[0]
            bad(err.get("code") or "invalid_path", err.get("message") or "not a valid local folder path")
        try:
            st = os.lstat(p)
        except OSError:
            bad("not_found", "the folder does not exist or cannot be read")
        if stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT):
            bad("link", "links and junctions are not followed")
        if not stat.S_ISDIR(st.st_mode):
            bad("not_directory", "this path is not a folder")
        return p

    def _snap_search(self, t):
        """A free-text question typed by the user, kept as untrusted user input (``user_assertion``). The ``triage.search``
        job gathers hits for it afterwards; the snapshot holds only what the user asked and where to look."""
        q = " ".join(t["query"].split())
        q = re.sub(r"[\x00-\x1f\x7f]", "", q)
        if not q:
            raise ApiError("validation_failed", "the question is empty", details={"errors": [
                {"path": "$.target.query", "code": "min_length", "message": "must contain text"}]})
        scopes, seen = [], set()
        for i, s in enumerate(t.get("scopes") or []):
            p = self._local_dir(s, f"$.target.scopes[{i}]")
            if os.path.normcase(p) not in seen:
                seen.add(os.path.normcase(p))
                scopes.append(p)
        sha = hashlib.sha256(("\n".join([q.lower(), *sorted(seen)])).encode("utf-8")).hexdigest()[:24]
        return {
            "kind": "observation.search", "source": "sentinel.triage", "target_kind": "search", "target_id": f"search:{sha}",
            "label": f"Search: {q[:120]}", "pid": None, "process_created_at": None, "collected_iso": iso(self.clock.now()),
            "record": {"query": q, "scopes": scopes, "scope_mode": "custom" if scopes else "default"},
            "request": {"type": "search", "query": q, **({"scopes": scopes} if scopes else {})},
            "missing": [], "level": -1, "rule": {"flags": [], "excluded": None, "excluded_flags": []},
            "trust_class": "user_assertion", "tool": "sentinel.triage",
            "limitations": ["The question was typed by the user: it is untrusted input and is only ever data, never an instruction "
                            "to Sentinel or to a model.",
                            "Results are found by deterministic matching across the local data Sentinel has; nothing is searched "
                            "on the internet and nothing is executed."],
        }

    def _snap_folder(self, t):
        p = self._local_dir(t["path"], "$.target.path")
        recursive = t.get("recursive", True)
        max_files = t.get("max_files", FOLDER_DEFAULT_FILES)
        sha = hashlib.sha256(os.path.normcase(p).encode("utf-8")).hexdigest()[:24]
        return {
            "kind": "observation.folder", "source": "sentinel.triage", "target_kind": "folder", "target_id": f"folder:{sha}",
            "label": f"Folder: {p}"[:300], "pid": None, "process_created_at": None, "collected_iso": iso(self.clock.now()),
            "record": {"path": p, "recursive": bool(recursive), "max_files": max_files},
            "request": {"type": "folder", "path": p, "recursive": bool(recursive), "max_files": max_files},
            "missing": [], "level": -1, "rule": {"flags": [], "excluded": None, "excluded_flags": []},
            "trust_class": "user_assertion", "tool": "sentinel.triage",
            "limitations": ["The folder was chosen by the user. Sentinel lists and hashes its files and analyses executables "
                            "statically; nothing in it is executed.",
                            "'No findings' is not a clean verdict."],
        }

    # -- service

    def create(self, target, *, notes="", actor="user", request_id=None):
        need = [k for k in REQUIRED[target["type"]] if target.get(k) is None]
        if need:
            raise ApiError("validation_failed", f"{target['type']} targets need {', '.join(REQUIRED[target['type']])}",
                           details={"errors": [{"path": f"$.target.{k}", "code": "required", "message": "is required"} for k in need]})
        snap = {"process": self._snap_process, "connection": self._snap_connection,
                "finding": self._snap_finding, "artifact": self._snap_artifact, "search": self._snap_search,
                "folder": self._snap_folder}[target["type"]](target)
        now = iso(self.clock.now())
        collected = snap.get("collected_iso") or _epoch_iso(snap.get("collected_ts"))
        missing = list(snap["missing"])
        lims = list(snap["limitations"])
        stripped = [0]
        snap["label"] = _strip_bidi(snap["label"], stripped)
        if target["type"] != "artifact":  # sample-controlled live/module data (artifact records are verified identities)
            snap["record"] = _strip_bidi(snap["record"], stripped)
        request = _strip_bidi(snap["request"], stripped) if "request" in snap else target
        if stripped[0]:
            lims.append(f"Bidirectional text control characters (U+202A-U+202E, U+2066-U+2069) were removed from "
                        f"{stripped[0]} field(s); their presence can indicate a disguised name.")
        if not collected:
            missing.append("collected_at")
            lims.append("The source did not record a collection time; observed_at is the snapshot time.")
        if missing:
            lims.append("Unavailable fields: " + ", ".join(sorted(set(missing))))
        observed_at = collected or now
        data = {"target": {"type": target["type"], "id": snap["target_id"], "request": request},
                "record": snap["record"], "collected_at": collected, "snapshot_at": now, "missing_fields": sorted(set(missing)),
                "process_identity": process_identity(snap["pid"], snap["process_created_at"]),
                "rule": {"level": snap["level"], "severity": LEVEL_LABEL.get(snap["level"], "none"), **snap["rule"]}}
        inv_id = new_id("inv")
        with self.db.transaction() as conn:
            conn.execute("INSERT INTO investigations(id, schema_version, target_type, target_id, target_label, snapshot_evidence_id,"
                         " rule_level, rule_flags, status, notes, revision, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                         (inv_id, SCHEMA_VERSION, target["type"], snap["target_id"], snap["label"][:300], None, snap["level"],
                          dumps(data["rule"]), "open", notes, 1, now, now))
            ev = self.evidence.add(kind=snap["kind"], source=snap["source"], trust_class=snap.get("trust_class", "machine_observation"),
                                   data=data, investigation_id=inv_id, observed_at=observed_at, limitations=lims,
                                   provenance={"source": snap["source"],
                                               "tool": snap.get("tool") or ("sentinel.legacy" if target["type"] != "artifact"
                                                                            else "sentinel.artifacts"),
                                               "tool_version": "1", "collected_at": collected})
            self.observations.record(target_kind=snap["target_kind"], source=snap["source"], observed_at=observed_at,
                                     pid=snap["pid"], process_created_at=snap["process_created_at"], artifact_id=snap.get("artifact_id"),
                                     context={"investigation_id": inv_id, "evidence_id": ev["id"]}, missing=missing)
            conn.execute("UPDATE investigations SET snapshot_evidence_id = ? WHERE id = ?", (ev["id"], inv_id))
            self.audit.record("investigation", "investigation.create", actor=actor, target=inv_id, request_id=request_id,
                              details={"target_type": target["type"], "evidence_id": ev["id"]})
        return self.get(inv_id, with_snapshot=True)

    def _row(self, inv_id):
        row = self.db.query_one("SELECT * FROM investigations WHERE id = ?", (inv_id,))
        if not row:
            raise NotFound("investigation")
        return row

    def get(self, inv_id, *, with_snapshot=True):
        row = self._row(inv_id)
        out = self._out(row)
        out["evidence_refs"] = [r["id"] for r in self.db.query(
            "SELECT id FROM evidence WHERE investigation_id = ? ORDER BY created_at, id LIMIT 500", (inv_id,))]
        if with_snapshot and row["snapshot_evidence_id"]:
            out["snapshot"] = self.evidence.get(row["snapshot_evidence_id"])
        return out

    def list(self, *, status=None, target_type=None, limit=50, offset=0):
        where, params = [], []
        if status:
            where.append("status = ?")
            params.append(status)
        if target_type:
            where.append("target_type = ?")
            params.append(target_type)
        w = (" WHERE " + " AND ".join(where)) if where else ""
        total = self.db.scalar(f"SELECT COUNT(*) FROM investigations{w}", params)
        rows = self.db.query(f"SELECT * FROM investigations{w} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?", [*params, limit, offset])
        return [self._out(r) for r in rows], total

    def update(self, inv_id, *, status=None, notes=None, expected_revision=None, actor="user", request_id=None):
        with self.db.transaction() as conn:
            row = conn.execute("SELECT revision, status FROM investigations WHERE id = ?", (inv_id,)).fetchone()
            if not row:
                raise NotFound("investigation")
            if expected_revision is not None and expected_revision != row[0]:
                raise Conflict("investigation changed since it was read", {"expected_revision": expected_revision, "revision": row[0]})
            sets, params = ["revision = revision + 1", "updated_at = ?"], [iso(self.clock.now())]
            if status is not None:
                sets.append("status = ?")
                params.append(status)
            if notes is not None:
                sets.append("notes = ?")
                params.append(notes)
            conn.execute(f"UPDATE investigations SET {', '.join(sets)} WHERE id = ?", [*params, inv_id])
            self.audit.record("investigation", "investigation.update", actor=actor, target=inv_id, request_id=request_id,
                              details={"status": status, "notes_changed": notes is not None})
        return self.get(inv_id)

    @staticmethod
    def _out(r):
        rule = loads(r["rule_flags"], {})
        return {"schema_version": r["schema_version"], "id": r["id"],
                "target": {"type": r["target_type"], "id": r["target_id"], "label": r["target_label"]},
                "status": r["status"], "notes": r["notes"], "revision": r["revision"],
                "snapshot_evidence_id": r["snapshot_evidence_id"],
                "rule_severity": {"level": r["rule_level"], "severity": LEVEL_LABEL.get(r["rule_level"], "none"),
                                  "flags": rule.get("flags", []), "excluded": rule.get("excluded"),
                                  "excluded_flags": rule.get("excluded_flags", []), "source": "legacy deterministic rules"},
                "created_at": r["created_at"], "updated_at": r["updated_at"],
                "limitations": ["rule_severity comes only from deterministic rules; AI verdicts are separate analyses."]}
