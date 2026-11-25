"""Foundation schema (versions 1-99). Feature packages own their own ranges (see docs/integration/LEDGER.md §3)."""

V1_CORE = """
CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    revision INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE settings_revision (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    revision INTEGER NOT NULL
);
INSERT INTO settings_revision(id, revision) VALUES (1, 0);

CREATE TABLE credentials (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    scheme TEXT NOT NULL,
    ciphertext BLOB NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE artifacts (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    path TEXT NOT NULL,
    path_key TEXT NOT NULL,
    display_name TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    format TEXT NOT NULL,
    mtime_ns INTEGER NOT NULL,
    file_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('valid', 'changed', 'missing')),
    registered_at TEXT NOT NULL,
    last_verified_at TEXT NOT NULL
);
CREATE UNIQUE INDEX artifacts_identity ON artifacts(path_key, sha256, file_id);
CREATE INDEX artifacts_sha256 ON artifacts(sha256);

CREATE TABLE observations (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    target_kind TEXT NOT NULL,
    artifact_id TEXT REFERENCES artifacts(id),
    pid INTEGER,
    process_created_at TEXT,
    observed_at TEXT NOT NULL,
    source TEXT NOT NULL,
    context TEXT NOT NULL,
    missing TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX observations_process ON observations(pid, process_created_at);
CREATE INDEX observations_artifact ON observations(artifact_id);

CREATE TABLE investigations (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    target_type TEXT NOT NULL CHECK (target_type IN ('process', 'connection', 'finding', 'artifact')),
    target_id TEXT NOT NULL,
    target_label TEXT NOT NULL,
    snapshot_evidence_id TEXT,
    rule_level INTEGER NOT NULL,
    rule_flags TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('open', 'in_progress', 'closed')),
    notes TEXT NOT NULL,
    revision INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX investigations_created ON investigations(created_at);
CREATE INDEX investigations_target ON investigations(target_type, target_id);
CREATE INDEX investigations_status ON investigations(status, created_at);

CREATE TABLE evidence (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    investigation_id TEXT REFERENCES investigations(id),
    kind TEXT NOT NULL,
    source TEXT NOT NULL,
    trust_class TEXT NOT NULL CHECK (trust_class IN ('machine_observation', 'external_claim', 'model_interpretation', 'user_assertion')),
    observed_at TEXT,
    data TEXT NOT NULL,
    limitations TEXT NOT NULL,
    provenance TEXT NOT NULL,
    digest TEXT NOT NULL,
    supersedes TEXT REFERENCES evidence(id),
    created_at TEXT NOT NULL
);
CREATE INDEX evidence_investigation ON evidence(investigation_id, created_at);
CREATE INDEX evidence_digest ON evidence(digest);
CREATE INDEX evidence_kind ON evidence(kind);
CREATE TRIGGER evidence_no_update BEFORE UPDATE ON evidence
BEGIN SELECT RAISE(ABORT, 'evidence is immutable; insert a superseding row'); END;
CREATE TRIGGER evidence_no_delete BEFORE DELETE ON evidence
BEGIN SELECT RAISE(ABORT, 'evidence is immutable'); END;

CREATE TABLE analyses (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    kind TEXT NOT NULL,
    investigation_id TEXT REFERENCES investigations(id),
    artifact_id TEXT REFERENCES artifacts(id),
    evidence_digest TEXT,
    tool TEXT NOT NULL,
    tool_version TEXT,
    model TEXT,
    config_digest TEXT,
    status TEXT NOT NULL,
    result TEXT,
    limitations TEXT NOT NULL,
    provenance TEXT NOT NULL,
    job_id TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX analyses_investigation ON analyses(investigation_id, created_at);
CREATE INDEX analyses_artifact ON analyses(artifact_id, created_at);
CREATE INDEX analyses_kind ON analyses(kind, created_at);

CREATE TABLE jobs (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    type TEXT NOT NULL,
    pool TEXT NOT NULL CHECK (pool IN ('light', 'heavy')),
    state TEXT NOT NULL CHECK (state IN ('queued', 'preflight', 'awaiting_approval', 'running', 'cancel_requested',
                                         'cancelled', 'partial', 'completed', 'failed', 'interrupted', 'blocked')),
    stage TEXT,
    progress REAL CHECK (progress IS NULL OR (progress >= 0 AND progress <= 1)),
    params TEXT NOT NULL,
    result TEXT,
    partial TEXT,
    result_refs TEXT NOT NULL,
    error TEXT,
    investigation_id TEXT,
    timeout_s REAL NOT NULL,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    updated_at TEXT NOT NULL
);
CREATE INDEX jobs_created ON jobs(created_at);
CREATE INDEX jobs_state ON jobs(state);
CREATE INDEX jobs_type ON jobs(type, created_at);

CREATE TABLE job_events (
    job_id TEXT NOT NULL REFERENCES jobs(id),
    seq INTEGER NOT NULL,
    at TEXT NOT NULL,
    type TEXT NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (job_id, seq)
);

CREATE TABLE approvals (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    action TEXT NOT NULL,
    session_digest TEXT NOT NULL,
    binding_digest TEXT NOT NULL,
    binding TEXT NOT NULL,
    preview TEXT NOT NULL,
    scope TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    consumed_request_id TEXT
);
CREATE INDEX approvals_created ON approvals(created_at);

CREATE TABLE audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    at TEXT NOT NULL,
    category TEXT NOT NULL,
    action TEXT NOT NULL,
    outcome TEXT NOT NULL,
    actor TEXT NOT NULL,
    request_id TEXT,
    target TEXT,
    details TEXT NOT NULL
);
CREATE INDEX audit_category ON audit(category, seq);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
"""

MIGRATIONS = [
    (1, "foundation_core", V1_CORE),
]
