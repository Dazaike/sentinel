"""Triage schema (LEDGER §3 range 800-899): open-ended search and folder investigations.

Migration 800 widens the foundation ``investigations.target_type`` CHECK (``search`` and ``folder`` are new target types).
SQLite cannot ALTER a CHECK, and rebuilding a table that other tables reference needs ``PRAGMA foreign_keys=OFF``, which
the migration runner cannot toggle inside its transaction. The change only *relaxes* a constraint, so existing rows stay
valid: it is applied with the documented ``writable_schema`` procedure (https://sqlite.org/lang_altertable.html#otheralter)
and verified inside the same transaction; if the schema text was not rewritten the migration fails and rolls back.
Connections opened afterwards see the new CHECK; ``triage.init`` closes the migrating thread's connection so it does too.
"""

OLD_CHECK = "CHECK (target_type IN ('process', 'connection', 'finding', 'artifact'))"
NEW_CHECK = "CHECK (target_type IN ('process', 'connection', 'finding', 'artifact', 'search', 'folder'))"


def _lit(s):
    return "'" + s.replace("'", "''") + "'"


_V800 = f"""
PRAGMA writable_schema = ON;
UPDATE sqlite_master SET sql = replace(sql, {_lit(OLD_CHECK)}, {_lit(NEW_CHECK)})
 WHERE type = 'table' AND name = 'investigations';
CREATE TEMP TABLE triage_check(ok INTEGER NOT NULL CHECK (ok = 1));
INSERT INTO triage_check SELECT count(*) FROM sqlite_master
 WHERE type = 'table' AND name = 'investigations' AND sql LIKE '%''folder''%';
DROP TABLE triage_check;
PRAGMA writable_schema = OFF;

CREATE TABLE triage_hits (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL REFERENCES investigations(id),
    job_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    matched TEXT NOT NULL,
    score INTEGER NOT NULL,
    severity TEXT,
    target TEXT NOT NULL,
    artifact_id TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX triage_hits_inv ON triage_hits(investigation_id, job_id, score DESC, seq);
CREATE INDEX triage_hits_source ON triage_hits(investigation_id, job_id, source);

CREATE TABLE triage_files (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL REFERENCES investigations(id),
    job_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    path TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime TEXT,
    sha256 TEXT,
    artifact_id TEXT,
    status TEXT NOT NULL,
    score INTEGER NOT NULL,
    band TEXT NOT NULL,
    factors TEXT NOT NULL,
    analysis TEXT,
    note TEXT,
    evidence_id TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX triage_files_inv ON triage_files(investigation_id, job_id, score DESC, seq);
"""

MIGRATIONS = [(800, "triage_core", _V800)]
